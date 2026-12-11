/*
 * Copyright (c) 2025-2026 Technical University of Munich.  All rights reserved.
 * $COPYRIGHT$
 *
 * Additional copyrights may follow
 *
 * $HEADER$
 */

/* Process set monitors.
 *
 * A requestor (typically the resource manager, attached as a tool) asks
 * its PMIx server to monitor the members of a process set
 * (PMIX_MONITOR_PSET with PMIX_PSET_NAME) or a list of procs
 * (PMIX_MONITOR_TARGET_PROCS) and receives one aggregated
 * PMIX_MONITOR_RESUSAGE_UPDATE event, carrying its PMIX_MONITOR_ID, every
 * PMIX_MONITOR_RESOURCE_RATE seconds. PMIx hands the
 * request up to us (pmix_server_monitor.c passes the keys here), because
 * only the DVM knows where the members run. The requestor must be
 * permitted on the job of every member.
 *
 * The master keeps one tracker per request. It asks every daemon that
 * hosts members to run an ordinary periodic pstat monitor
 * (PMIX_MONITOR_PROC_RESOURCE_USAGE with PMIX_MONITOR_TARGET_PROCS and
 * PMIX_MONITOR_RESOURCE_RATE) on its local members. Each daemon's PMIx
 * server delivers the samples to the daemon as PMIX_MONITOR_RESUSAGE_UPDATE
 * events; the daemon sums them per metric and sends the sums to the
 * master, which averages over all members and, once per update interval,
 * sends the requestor's daemon the alert to pass to the requestor.
 *
 * Metrics pstat cannot measure (hardware counters, an iteration count)
 * are provided by the application processes themselves
 * (PMIX_SEND_PSET_MONITOR); the master averages the latest value of each
 * provider into the next alert of every monitor the provider is a member
 * of.
 *
 * Everything below runs on the PRRTE progress thread except the two entry
 * points PMIx calls, which only copy their arguments and thread-shift.
 */

#include "prte_config.h"
#ifdef HAVE_UNISTD_H
#    include <unistd.h>
#endif
#include <stdio.h>
#include <string.h>

#include "src/pmix/pmix-internal.h"
#include "src/util/pmix_argv.h"
#include "src/util/pmix_output.h"
#include "src/util/pmix_printf.h"
#include "src/mca/errmgr/errmgr.h"
#include "src/rml/rml.h"
#include "src/runtime/prte_globals.h"
#include "src/util/name_fns.h"
#include "src/prted/pmix/pmix_server_internal.h"

#if PRTE_PMIX_PSET_MONITOR

/* commands on PRTE_RML_TAG_PSET_MONITOR_REQ */
#define PSMON_START         1   // to the master: start a monitor
#define PSMON_CANCEL        2   // to the master: cancel a requestor's monitors
#define PSMON_PROVIDE       3   // to the master: metrics a process provides
#define PSMON_SAMPLE_START  4   // master to a daemon: sample local members
#define PSMON_SAMPLE_STOP   5   // master to a daemon: stop sampling
/* commands on PRTE_RML_TAG_PSET_MONITOR_UPDATE */
#define PSMON_SAMPLE        1   // daemon to the master: one local sample
#define PSMON_ALERT         2   // master to the requestor's daemon

/* the pstat monitors we start carry this id prefix, so the samples of
 * our monitors are told apart from anything else on the event code */
#define PSMON_ID_PREFIX "prte.psmon."

/* the metrics a requestor may ask for, and the pstat field that measures
 * each - NULL where only the processes themselves can provide it */
static const struct {
    const char *key;
    const char *pstat;
} psmon_metrics[] = {
    {"PMIX_CPU_CYCLES", NULL},
    {"PMIX_INSTRUCTIONS", NULL},
    {"PMIX_CACHE_MISSES", NULL},
    {"PMIX_BRANCH_MISSES", NULL},
    {"PMIX_TASK_CLOCK", NULL},
    {"ITERATION", NULL},
    {"counterlib_data", NULL},
    {"PMIX_CPU_USAGE_PERCENT", PMIX_PROC_PERCENT_CPU},
    {PMIX_PROC_OS_STATE, PMIX_PROC_OS_STATE},
    {PMIX_PROC_TIME, PMIX_PROC_TIME},
    {PMIX_PROC_PERCENT_CPU, PMIX_PROC_PERCENT_CPU},
    {PMIX_PROC_PRIORITY, PMIX_PROC_PRIORITY},
    {PMIX_PROC_NUM_THREADS, PMIX_PROC_NUM_THREADS},
    {PMIX_PROC_PSS, PMIX_PROC_PSS},
    {PMIX_PROC_VSIZE, PMIX_PROC_VSIZE},
    {PMIX_PROC_RSS, PMIX_PROC_RSS},
    {PMIX_PROC_PEAK_VSIZE, PMIX_PROC_PEAK_VSIZE},
    {PMIX_PROC_CPU, PMIX_PROC_CPU},
    {PMIX_PROC_SAMPLE_TIME, PMIX_PROC_SAMPLE_TIME},
};
#define PSMON_NMETRICS (sizeof(psmon_metrics) / sizeof(psmon_metrics[0]))

static int metric_index(const char *key)
{
    size_t n;

    for (n = 0; n < PSMON_NMETRICS; n++) {
        if (PMIx_Check_key(key, psmon_metrics[n].key)) {
            return (int) n;
        }
    }
    return -1;
}

/* a contribution to a monitor: a daemon's latest sample of its local
 * members, or the latest metrics one process provided */
typedef struct {
    pmix_list_item_t super;
    pmix_proc_t who;
    size_t nprocs;      // members a daemon's sample covers
    pmix_proc_t *procs; // while grouping members: the daemon's members
    pmix_info_t *info;
    size_t ninfo;
} psmon_part_t;
static void part_con(psmon_part_t *p)
{
    PMIX_LOAD_PROCID(&p->who, NULL, PMIX_RANK_INVALID);
    p->nprocs = 0;
    p->procs = NULL;
    p->info = NULL;
    p->ninfo = 0;
}
static void part_des(psmon_part_t *p)
{
    free(p->procs);
    if (NULL != p->info) {
        PMIX_INFO_FREE(p->info, p->ninfo);
    }
}
static PMIX_CLASS_INSTANCE(psmon_part_t, pmix_list_item_t, part_con, part_des);

/* the master's record of one monitor request */
typedef struct {
    pmix_list_item_t super;
    uint32_t mid;               // DVM-wide number of this monitor
    pmix_proc_t requestor;
    pmix_rank_t rdaemon;        // the daemon the requestor is attached to
    char *id;                   // the requestor's PMIX_MONITOR_ID, if any
    char *pset;                 // the monitored process set, or
    pmix_proc_t *targets;       // the monitored procs
    size_t ntargets;
    uint32_t update;            // seconds between alerts
    pmix_info_t *keys;          // requested metrics, typed as asked
    size_t nkeys;
    pmix_list_t daemons;        // psmon_part_t per sampling daemon
    pmix_list_t provided;       // psmon_part_t per providing process
    bool fresh;                 // a contribution arrived since the last alert
    prte_event_t timer;
    bool timer_active;
} psmon_t;
static void psmon_con(psmon_t *p)
{
    p->mid = 0;
    p->id = NULL;
    p->pset = NULL;
    p->targets = NULL;
    p->ntargets = 0;
    p->update = 0;
    p->keys = NULL;
    p->nkeys = 0;
    PMIX_CONSTRUCT(&p->daemons, pmix_list_t);
    PMIX_CONSTRUCT(&p->provided, pmix_list_t);
    PMIX_LOAD_PROCID(&p->requestor, NULL, PMIX_RANK_INVALID);
    p->rdaemon = PMIX_RANK_INVALID;
    p->fresh = false;
    memset(&p->timer, 0, sizeof(p->timer));
    p->timer_active = false;
}
static void psmon_des(psmon_t *p)
{
    if (p->timer_active) {
        prte_event_evtimer_del(&p->timer);
    }
    free(p->id);
    free(p->pset);
    free(p->targets);
    if (NULL != p->keys) {
        PMIX_INFO_FREE(p->keys, p->nkeys);
    }
    PMIX_LIST_DESTRUCT(&p->daemons);
    PMIX_LIST_DESTRUCT(&p->provided);
}
static PMIX_CLASS_INSTANCE(psmon_t, pmix_list_item_t, psmon_con, psmon_des);

/* a daemon's record of the pstat monitor it runs for one monitor */
typedef struct {
    pmix_list_item_t super;
    uint32_t mid;
    char *id;                   // the pstat monitor's PMIX_MONITOR_ID
    char **pkeys;               // the pstat fields the master wants
} psmon_local_t;
static void local_con(psmon_local_t *p)
{
    p->mid = 0;
    p->id = NULL;
    p->pkeys = NULL;
}
static void local_des(psmon_local_t *p)
{
    free(p->id);
    PMIx_Argv_free(p->pkeys);
}
static PMIX_CLASS_INSTANCE(psmon_local_t, pmix_list_item_t, local_con, local_des);

/* a requestor attached to this daemon that started a monitor */
typedef struct {
    pmix_list_item_t super;
    pmix_proc_t proc;
} psmon_requestor_t;
static PMIX_CLASS_INSTANCE(psmon_requestor_t, pmix_list_item_t, NULL, NULL);

static pmix_list_t trackers = PMIX_LIST_STATIC_INIT(trackers);     // master
static pmix_list_t locals = PMIX_LIST_STATIC_INIT(locals);         // every daemon
static pmix_list_t requestors = PMIX_LIST_STATIC_INIT(requestors); // every daemon
static uint32_t next_mid = 0;

/* carries an upcall's or an event's arguments onto our progress thread */
typedef struct {
    pmix_object_t super;
    prte_event_t ev;
    pmix_proc_t proc;
    pmix_info_t monitor;
    pmix_info_t *info;
    size_t ninfo;
    pmix_info_cbfunc_t cbfunc;
    void *cbdata;
} psmon_caddy_t;
static void cd_con(psmon_caddy_t *p)
{
    PMIX_LOAD_PROCID(&p->proc, NULL, PMIX_RANK_INVALID);
    PMIX_INFO_CONSTRUCT(&p->monitor);
    p->info = NULL;
    p->ninfo = 0;
    p->cbfunc = NULL;
    p->cbdata = NULL;
}
static void cd_des(psmon_caddy_t *p)
{
    PMIX_INFO_DESTRUCT(&p->monitor);
    if (NULL != p->info) {
        PMIX_INFO_FREE(p->info, p->ninfo);
    }
}
static PMIX_CLASS_INSTANCE(psmon_caddy_t, pmix_object_t, cd_con, cd_des);

/* the arrays a PMIx_Process_monitor_nb call borrows until it completes */
typedef struct {
    pmix_object_t super;
    pmix_info_t monitor;
    pmix_info_t *dirs;
    size_t ndirs;
} psmon_call_t;
static void call_con(psmon_call_t *p)
{
    PMIX_INFO_CONSTRUCT(&p->monitor);
    p->dirs = NULL;
    p->ndirs = 0;
}
static void call_des(psmon_call_t *p)
{
    PMIX_INFO_DESTRUCT(&p->monitor);
    if (NULL != p->dirs) {
        PMIX_INFO_FREE(p->dirs, p->ndirs);
    }
}
static PMIX_CLASS_INSTANCE(psmon_call_t, pmix_object_t, call_con, call_des);

/* runs on the PMIx progress thread and touches only its own allocation */
static void call_complete(pmix_status_t status, pmix_info_t *info, size_t ninfo, void *cbdata,
                          pmix_release_cbfunc_t release_fn, void *release_cbdata)
{
    psmon_call_t *call = (psmon_call_t *) cbdata;
    PRTE_HIDE_UNUSED_PARAMS(info, ninfo);

    if (PMIX_SUCCESS != status) {
        pmix_output_verbose(2, prte_pmix_server_globals.output,
                            "pset monitor: local pstat request %s failed: %s",
                            call->monitor.key, PMIx_Error_string(status));
    }
    if (NULL != release_fn) {
        release_fn(release_cbdata);
    }
    PMIX_RELEASE(call);
}

static void notify_release(pmix_status_t status, void *cbdata)
{
    psmon_caddy_t *cd = (psmon_caddy_t *) cbdata;
    PRTE_HIDE_UNUSED_PARAMS(status);
    PMIX_RELEASE(cd);
}

static bool value_to_double(const pmix_value_t *v, double *d)
{
    switch (v->type) {
    case PMIX_FLOAT:
        *d = v->data.fval;
        return true;
    case PMIX_DOUBLE:
        *d = v->data.dval;
        return true;
    case PMIX_TIMEVAL:
        *d = (double) v->data.tv.tv_sec + (double) v->data.tv.tv_usec / 1000000.0;
        return true;
    case PMIX_TIME:
        *d = (double) v->data.time;
        return true;
    case PMIX_BOOL:
    case PMIX_STRING:
    case PMIX_UNDEF:
        return false;
    default:
        /* every integer width */
        return (PMIX_SUCCESS == PMIx_Value_get_number(v, d, PMIX_DOUBLE));
    }
}

/* add key = d to the list, typed as the requestor asked */
static pmix_status_t add_number(void *ilist, const char *key, double d, pmix_data_type_t type)
{
    uint64_t u64 = (d < 0) ? 0 : (uint64_t) d;
    int64_t i64 = (int64_t) d;
    uint32_t u32 = (uint32_t) u64;
    int32_t i32 = (int32_t) i64;
    uint16_t u16 = (uint16_t) u64;
    int16_t i16 = (int16_t) i64;
    uint8_t u8 = (uint8_t) u64;
    int8_t i8 = (int8_t) i64;
    int i = (int) i64;
    unsigned int ui = (unsigned int) u64;
    size_t sz = (size_t) u64;
    float f = (float) d;
    time_t t = (time_t) i64;
    pid_t pid = (pid_t) i64;
    struct timeval tv;

    switch (type) {
    case PMIX_UINT64:
        return PMIx_Info_list_add(ilist, key, &u64, type);
    case PMIX_INT64:
        return PMIx_Info_list_add(ilist, key, &i64, type);
    case PMIX_UINT32:
        return PMIx_Info_list_add(ilist, key, &u32, type);
    case PMIX_INT32:
        return PMIx_Info_list_add(ilist, key, &i32, type);
    case PMIX_UINT16:
        return PMIx_Info_list_add(ilist, key, &u16, type);
    case PMIX_INT16:
        return PMIx_Info_list_add(ilist, key, &i16, type);
    case PMIX_UINT8:
        return PMIx_Info_list_add(ilist, key, &u8, type);
    case PMIX_INT8:
        return PMIx_Info_list_add(ilist, key, &i8, type);
    case PMIX_INT:
        return PMIx_Info_list_add(ilist, key, &i, type);
    case PMIX_UINT:
        return PMIx_Info_list_add(ilist, key, &ui, type);
    case PMIX_SIZE:
        return PMIx_Info_list_add(ilist, key, &sz, type);
    case PMIX_FLOAT:
        return PMIx_Info_list_add(ilist, key, &f, type);
    case PMIX_TIME:
        return PMIx_Info_list_add(ilist, key, &t, type);
    case PMIX_PID:
        return PMIx_Info_list_add(ilist, key, &pid, type);
    case PMIX_TIMEVAL:
        tv.tv_sec = (time_t) d;
        tv.tv_usec = (suseconds_t) ((d - (double) tv.tv_sec) * 1000000.0);
        return PMIx_Info_list_add(ilist, key, &tv, type);
    default:
        return PMIx_Info_list_add(ilist, key, &d, PMIX_DOUBLE);
    }
}

static const pmix_info_t *find_info(const pmix_info_t *info, size_t ninfo, const char *key)
{
    size_t n;

    for (n = 0; n < ninfo; n++) {
        if (PMIx_Check_key(info[n].key, key)) {
            return &info[n];
        }
    }
    return NULL;
}

/* the process set of this name, as the master or a daemon knows it */
static prte_pmix_server_pset_t *find_pset(const char *name)
{
    prte_pmix_server_pset_t *ps;

    PMIX_LIST_FOREACH (ps, &prte_pmix_server_globals.psets, prte_pmix_server_pset_t) {
        if (NULL != ps->name && 0 == strcmp(ps->name, name)) {
            return ps;
        }
    }
    return NULL;
}

/* A start request: what to monitor, and how often. Shared by the daemon
 * the requestor is attached to (to answer it) and the master (to act). */
typedef struct {
    char *id;
    char *pset;
    const pmix_proc_t *targets;
    size_t ntargets;
    uint32_t update;
    prte_pmix_server_pset_t *ps;
} psmon_spec_t;

/* the members of a monitor: those of its process set, or its targets */
static void spec_members(const psmon_spec_t *spec, const pmix_proc_t **members, size_t *nmembers)
{
    if (NULL != spec->ps) {
        *members = spec->ps->members;
        *nmembers = spec->ps->num_members;
    } else {
        *members = spec->targets;
        *nmembers = spec->ntargets;
    }
}

static pmix_status_t parse_start(const pmix_proc_t *requestor, const pmix_info_t *dirs,
                                 size_t ndirs, psmon_spec_t *spec)
{
    const pmix_proc_t *members;
    const pmix_data_array_t *darray;
    prte_job_t *jdata;
    size_t n, nmembers;
    pmix_status_t rc;

    memset(spec, 0, sizeof(*spec));
    for (n = 0; n < ndirs; n++) {
        if (PMIx_Check_key(dirs[n].key, PMIX_MONITOR_RESOURCE_RATE)) {
            rc = PMIx_Value_get_number(&dirs[n].value, &spec->update, PMIX_UINT32);
            if (PMIX_SUCCESS != rc) {
                return PMIX_ERR_BAD_PARAM;
            }
        } else if (PMIx_Check_key(dirs[n].key, PMIX_PSET_NAME)) {
            if (PMIX_STRING != dirs[n].value.type || NULL == dirs[n].value.data.string) {
                return PMIX_ERR_BAD_PARAM;
            }
            spec->pset = dirs[n].value.data.string;
        } else if (PMIx_Check_key(dirs[n].key, PMIX_MONITOR_TARGET_PROCS)) {
            darray = dirs[n].value.data.darray;
            if (PMIX_DATA_ARRAY != dirs[n].value.type || NULL == darray ||
                PMIX_PROC != darray->type || 0 == darray->size || NULL == darray->array) {
                return PMIX_ERR_BAD_PARAM;
            }
            spec->targets = (const pmix_proc_t *) darray->array;
            spec->ntargets = darray->size;
        } else if (PMIx_Check_key(dirs[n].key, PMIX_MONITOR_ID)) {
            if (PMIX_STRING != dirs[n].value.type || NULL == dirs[n].value.data.string) {
                return PMIX_ERR_BAD_PARAM;
            }
            spec->id = dirs[n].value.data.string;
        }
    }
    if (0 == spec->update) {
        return PMIX_ERR_BAD_PARAM;
    }
    /* a process set or a list of procs - not both, not neither */
    if ((NULL == spec->pset) == (NULL == spec->targets)) {
        return PMIX_ERR_BAD_PARAM;
    }
    if (NULL != spec->pset) {
        spec->ps = find_pset(spec->pset);
        if (NULL == spec->ps || 0 == spec->ps->num_members) {
            return PMIX_ERR_BAD_PARAM;
        }
    }

    /* the requestor must be permitted on the job of every member, as
     * for any other monitor of procs (PMIX_MONITOR_TARGET_PROCS) */
    spec_members(spec, &members, &nmembers);
    for (n = 0; n < nmembers; n++) {
        if (PMIX_NSPACE_INVALID(members[n].nspace)) {
            return PMIX_ERR_BAD_PARAM;
        }
        jdata = prte_get_job_data_object(members[n].nspace);
        if (NULL == jdata) {
            return PMIX_ERR_NOT_FOUND;
        }
        if (!prte_pmix_server_request_permitted(requestor, dirs, ndirs, jdata)) {
            return PMIX_ERR_NO_PERMISSIONS;
        }
    }
    return PMIX_SUCCESS;
}

static void send_to(pmix_rank_t rank, pmix_data_buffer_t *buf, prte_rml_tag_t tag)
{
    int rc;

    PRTE_RML_SEND(rc, rank, buf, tag);
    if (PRTE_SUCCESS != rc) {
        PRTE_ERROR_LOG(rc);
        PMIX_DATA_BUFFER_RELEASE(buf);
    }
}

/* pack a command, a proc and an info array - the shape of every request
 * a daemon passes to the master */
static pmix_data_buffer_t *pack_request(uint8_t cmd, const pmix_proc_t *proc,
                                        const pmix_info_t *info, size_t ninfo)
{
    pmix_data_buffer_t *buf;
    pmix_status_t rc;

    PMIX_DATA_BUFFER_CREATE(buf);
    rc = PMIx_Data_pack(NULL, buf, &cmd, 1, PMIX_UINT8);
    if (PMIX_SUCCESS == rc) {
        rc = PMIx_Data_pack(NULL, buf, (void *) proc, 1, PMIX_PROC);
    }
    if (PMIX_SUCCESS == rc) {
        rc = PMIx_Data_pack(NULL, buf, &ninfo, 1, PMIX_SIZE);
    }
    if (PMIX_SUCCESS == rc && 0 < ninfo) {
        rc = PMIx_Data_pack(NULL, buf, (void *) info, ninfo, PMIX_INFO);
    }
    if (PMIX_SUCCESS != rc) {
        PMIX_ERROR_LOG(rc);
        PMIX_DATA_BUFFER_RELEASE(buf);
        return NULL;
    }
    return buf;
}

static pmix_status_t unpack_infos(pmix_data_buffer_t *buf, pmix_info_t **info, size_t *ninfo)
{
    pmix_status_t rc;
    int32_t cnt = 1;

    *info = NULL;
    rc = PMIx_Data_unpack(NULL, buf, ninfo, &cnt, PMIX_SIZE);
    if (PMIX_SUCCESS != rc) {
        return rc;
    }
    if (0 == *ninfo) {
        return PMIX_SUCCESS;
    }
    if (!prte_pmix_count_fits(buf, *ninfo)) {
        return PMIX_ERR_BAD_PARAM;
    }
    PMIX_INFO_CREATE(*info, *ninfo);
    cnt = (int32_t) *ninfo;
    rc = PMIx_Data_unpack(NULL, buf, *info, &cnt, PMIX_INFO);
    if (PMIX_SUCCESS != rc) {
        PMIX_INFO_FREE(*info, *ninfo);
        *info = NULL;
    }
    return rc;
}

/****    MASTER    ****/

static psmon_part_t *find_part(pmix_list_t *parts, const pmix_proc_t *who)
{
    psmon_part_t *p;

    PMIX_LIST_FOREACH (p, parts, psmon_part_t) {
        if (PMIX_CHECK_PROCID_STRICT(&p->who, who)) {
            return p;
        }
    }
    return NULL;
}

/* the value of one requested metric: the processes' own figure where
 * any provided one, else the average pstat measured, else zero */
static void add_metric(void *ilist, psmon_t *trk, const pmix_info_t *key)
{
    psmon_part_t *p;
    const pmix_info_t *iptr;
    const char *pstat, *str = NULL;
    double d, sum = 0.0;
    size_t n = 0;
    int idx;

    idx = metric_index(key->key);
    pstat = psmon_metrics[idx].pstat;

    PMIX_LIST_FOREACH (p, &trk->provided, psmon_part_t) {
        iptr = find_info(p->info, p->ninfo, key->key);
        if (NULL == iptr) {
            continue;
        }
        if (PMIX_STRING == iptr->value.type) {
            if (NULL == str) {
                str = iptr->value.data.string;
            }
        } else if (value_to_double(&iptr->value, &d)) {
            sum += d;
            ++n;
        }
    }
    if (0 == n && NULL == str && NULL != pstat) {
        PMIX_LIST_FOREACH (p, &trk->daemons, psmon_part_t) {
            iptr = find_info(p->info, p->ninfo, pstat);
            if (NULL == iptr || 0 == p->nprocs) {
                continue;
            }
            if (PMIX_STRING == iptr->value.type) {
                if (NULL == str) {
                    str = iptr->value.data.string;
                }
            } else if (PMIX_DOUBLE == iptr->value.type) {
                // a daemon reports the sum over its members
                sum += iptr->value.data.dval;
                n += p->nprocs;
            }
        }
    }

    if (PMIX_STRING == key->value.type) {
        PMIx_Info_list_add(ilist, key->key, (NULL == str) ? "" : str, PMIX_STRING);
        return;
    }
    add_number(ilist, key->key, (0 == n) ? 0.0 : sum / (double) n, key->value.type);
}

static void deliver_alert(const pmix_proc_t *requestor, pmix_info_t *info, size_t ninfo)
{
    psmon_caddy_t *cd;
    pmix_status_t rc;
    size_t n;
    bool flag = true;

    /* add the routing - the requestor alone, and not out of this daemon */
    cd = PMIX_NEW(psmon_caddy_t);
    cd->ninfo = ninfo + 2;
    PMIX_INFO_CREATE(cd->info, cd->ninfo);
    for (n = 0; n < ninfo; n++) {
        PMIX_INFO_XFER(&cd->info[n], &info[n]);
    }
    PMIX_INFO_LOAD(&cd->info[ninfo], PMIX_EVENT_CUSTOM_RANGE, requestor, PMIX_PROC);
    PMIX_INFO_LOAD(&cd->info[ninfo + 1], "prte.notify.donotloop", &flag, PMIX_BOOL);
    rc = PMIx_Notify_event(PMIX_MONITOR_RESUSAGE_UPDATE, PRTE_PROC_MY_NAME, PMIX_RANGE_CUSTOM,
                           cd->info, cd->ninfo, notify_release, cd);
    if (PMIX_SUCCESS != rc) {
        if (PMIX_OPERATION_SUCCEEDED != rc) {
            PMIX_ERROR_LOG(rc);
        }
        PMIX_RELEASE(cd);
    }
}

static void send_alert(psmon_t *trk)
{
    void *ilist;
    pmix_data_array_t darray;
    pmix_data_buffer_t *buf;
    uint8_t cmd = PSMON_ALERT;
    pmix_status_t rc;
    size_t n;

    ilist = PMIx_Info_list_start();
    if (NULL != trk->id) {
        PMIx_Info_list_add(ilist, PMIX_MONITOR_ID, trk->id, PMIX_STRING);
    }
    if (NULL != trk->pset) {
        PMIx_Info_list_add(ilist, PMIX_PSET_NAME, trk->pset, PMIX_STRING);
    }
    for (n = 0; n < trk->nkeys; n++) {
        add_metric(ilist, trk, &trk->keys[n]);
    }
    rc = PMIx_Info_list_convert(ilist, &darray);
    PMIx_Info_list_release(ilist);
    if (PMIX_SUCCESS != rc) {
        PMIX_ERROR_LOG(rc);
        PMIX_DATA_ARRAY_DESTRUCT(&darray);
        return;
    }

    if (trk->rdaemon == PRTE_PROC_MY_NAME->rank) {
        deliver_alert(&trk->requestor, (pmix_info_t *) darray.array, darray.size);
    } else {
        buf = pack_request(cmd, &trk->requestor, (pmix_info_t *) darray.array, darray.size);
        if (NULL != buf) {
            send_to(trk->rdaemon, buf, PRTE_RML_TAG_PSET_MONITOR_UPDATE);
        }
    }
    PMIX_DATA_ARRAY_DESTRUCT(&darray);
}

static void alert_timer(int fd, short args, void *cbdata)
{
    psmon_t *trk = (psmon_t *) cbdata;
    struct timeval tv;
    PRTE_HIDE_UNUSED_PARAMS(fd, args);

    if (trk->fresh) {
        send_alert(trk);
        trk->fresh = false;
    }
    tv.tv_sec = trk->update;
    tv.tv_usec = 0;
    prte_event_evtimer_add(&trk->timer, &tv);
}

static void pack_sample_start(pmix_data_buffer_t *buf, psmon_t *trk, uint32_t sample,
                              pmix_proc_t *procs, size_t nprocs, char **pkeys)
{
    uint8_t cmd = PSMON_SAMPLE_START;
    int32_t nkeys = PMIx_Argv_count(pkeys);
    pmix_status_t rc;

    rc = PMIx_Data_pack(NULL, buf, &cmd, 1, PMIX_UINT8);
    if (PMIX_SUCCESS == rc) {
        rc = PMIx_Data_pack(NULL, buf, &trk->mid, 1, PMIX_UINT32);
    }
    if (PMIX_SUCCESS == rc) {
        rc = PMIx_Data_pack(NULL, buf, &sample, 1, PMIX_UINT32);
    }
    if (PMIX_SUCCESS == rc) {
        rc = PMIx_Data_pack(NULL, buf, &nprocs, 1, PMIX_SIZE);
    }
    if (PMIX_SUCCESS == rc) {
        rc = PMIx_Data_pack(NULL, buf, procs, nprocs, PMIX_PROC);
    }
    if (PMIX_SUCCESS == rc) {
        rc = PMIx_Data_pack(NULL, buf, &nkeys, 1, PMIX_INT32);
    }
    if (PMIX_SUCCESS == rc && 0 < nkeys) {
        rc = PMIx_Data_pack(NULL, buf, pkeys, nkeys, PMIX_STRING);
    }
    if (PMIX_SUCCESS != rc) {
        PMIX_ERROR_LOG(rc);
    }
}

/* add proc to the member list of the daemon hosting it */
static void add_member(pmix_list_t *bydmn, const pmix_proc_t *proc)
{
    prte_proc_t *pptr;
    psmon_part_t *p;
    pmix_proc_t dmn, *procs;

    pptr = prte_get_proc_object(proc);
    if (NULL == pptr || NULL == pptr->node || NULL == pptr->node->daemon) {
        return;
    }
    PMIX_XFER_PROCID(&dmn, &pptr->node->daemon->name);
    p = find_part(bydmn, &dmn);
    if (NULL == p) {
        p = PMIX_NEW(psmon_part_t);
        PMIX_XFER_PROCID(&p->who, &dmn);
        pmix_list_append(bydmn, &p->super);
    }
    procs = (pmix_proc_t *) realloc(p->procs, (p->nprocs + 1) * sizeof(pmix_proc_t));
    if (NULL == procs) {
        return;
    }
    PMIX_XFER_PROCID(&procs[p->nprocs], proc);
    p->procs = procs;
    ++p->nprocs;
}

static void start_monitor(const pmix_proc_t *requestor, pmix_rank_t rdaemon,
                          pmix_info_t *dirs, size_t ndirs)
{
    psmon_spec_t spec;
    psmon_t *trk;
    pmix_list_t bydmn;
    psmon_part_t *p, *pd;
    pmix_data_buffer_t *buf;
    prte_job_t *jdata;
    prte_proc_t *pptr;
    pmix_proc_t member;
    const pmix_proc_t *members;
    size_t nmembers;
    char **pkeys = NULL;
    struct timeval tv;
    size_t n, k;
    int idx, i;

    if (PMIX_SUCCESS != parse_start(requestor, dirs, ndirs, &spec)) {
        // the requestor's daemon already answered - nothing to do
        return;
    }

    trk = PMIX_NEW(psmon_t);
    trk->mid = ++next_mid;
    PMIX_XFER_PROCID(&trk->requestor, requestor);
    trk->rdaemon = rdaemon;
    trk->update = spec.update;
    if (NULL != spec.id) {
        trk->id = strdup(spec.id);
    }
    if (NULL != spec.pset) {
        trk->pset = strdup(spec.pset);
    } else {
        trk->targets = (pmix_proc_t *) malloc(spec.ntargets * sizeof(pmix_proc_t));
        if (NULL == trk->targets) {
            PMIX_RELEASE(trk);
            return;
        }
        memcpy(trk->targets, spec.targets, spec.ntargets * sizeof(pmix_proc_t));
        trk->ntargets = spec.ntargets;
    }

    /* the metrics they asked for, and the pstat fields measuring them */
    for (n = 0; n < ndirs; n++) {
        if (0 <= metric_index(dirs[n].key)) {
            ++trk->nkeys;
        }
    }
    if (0 < trk->nkeys) {
        PMIX_INFO_CREATE(trk->keys, trk->nkeys);
        for (n = 0, k = 0; n < ndirs; n++) {
            idx = metric_index(dirs[n].key);
            if (0 > idx) {
                continue;
            }
            PMIX_INFO_XFER(&trk->keys[k], &dirs[n]);
            ++k;
            if (NULL != psmon_metrics[idx].pstat) {
                PMIx_Argv_append_unique_nosize(&pkeys, psmon_metrics[idx].pstat);
            }
        }
    }

    /* group the members by the daemon hosting them */
    PMIX_CONSTRUCT(&bydmn, pmix_list_t);
    spec_members(&spec, &members, &nmembers);
    for (n = 0; n < nmembers; n++) {
        if (PMIX_RANK_WILDCARD != members[n].rank) {
            add_member(&bydmn, &members[n]);
            continue;
        }
        jdata = prte_get_job_data_object(members[n].nspace);
        for (i = 0; NULL != jdata && i < jdata->procs->size; i++) {
            pptr = (prte_proc_t *) pmix_pointer_array_get_item(jdata->procs, i);
            if (NULL != pptr) {
                PMIX_XFER_PROCID(&member, &pptr->name);
                add_member(&bydmn, &member);
            }
        }
    }

    /* every daemon hosting members samples them */
    PMIX_LIST_FOREACH (p, &bydmn, psmon_part_t) {
        PMIX_DATA_BUFFER_CREATE(buf);
        pack_sample_start(buf, trk, spec.update, p->procs, p->nprocs, pkeys);
        send_to(p->who.rank, buf, PRTE_RML_TAG_PSET_MONITOR_REQ);
        pd = PMIX_NEW(psmon_part_t);
        PMIX_XFER_PROCID(&pd->who, &p->who);
        pmix_list_append(&trk->daemons, &pd->super);
    }
    PMIX_LIST_DESTRUCT(&bydmn);
    PMIx_Argv_free(pkeys);

    pmix_output_verbose(2, prte_pmix_server_globals.output,
                        "%s pset monitor %u (%s) of %s for %s on %d daemons",
                        PRTE_NAME_PRINT(PRTE_PROC_MY_NAME), trk->mid,
                        (NULL == trk->id) ? "no id" : trk->id,
                        (NULL == trk->pset) ? "listed procs" : trk->pset,
                        PRTE_NAME_PRINT(requestor), (int) pmix_list_get_size(&trk->daemons));

    pmix_list_append(&trackers, &trk->super);
    prte_event_evtimer_set(prte_event_base, &trk->timer, alert_timer, trk);
    tv.tv_sec = trk->update;
    tv.tv_usec = 0;
    prte_event_evtimer_add(&trk->timer, &tv);
    trk->timer_active = true;
}

static void stop_monitor(psmon_t *trk)
{
    psmon_part_t *p;
    pmix_data_buffer_t *buf;
    uint8_t cmd = PSMON_SAMPLE_STOP;
    pmix_status_t rc;

    pmix_output_verbose(2, prte_pmix_server_globals.output,
                        "%s pset monitor %u (%s) stopped",
                        PRTE_NAME_PRINT(PRTE_PROC_MY_NAME), trk->mid,
                        (NULL == trk->id) ? "no id" : trk->id);
    PMIX_LIST_FOREACH (p, &trk->daemons, psmon_part_t) {
        PMIX_DATA_BUFFER_CREATE(buf);
        rc = PMIx_Data_pack(NULL, buf, &cmd, 1, PMIX_UINT8);
        if (PMIX_SUCCESS == rc) {
            rc = PMIx_Data_pack(NULL, buf, &trk->mid, 1, PMIX_UINT32);
        }
        if (PMIX_SUCCESS != rc) {
            PMIX_ERROR_LOG(rc);
            PMIX_DATA_BUFFER_RELEASE(buf);
            continue;
        }
        send_to(p->who.rank, buf, PRTE_RML_TAG_PSET_MONITOR_REQ);
    }
    pmix_list_remove_item(&trackers, &trk->super);
    PMIX_RELEASE(trk);
}

/* a NULL id cancels every monitor of the requestor */
static void cancel_monitors(const pmix_proc_t *requestor, const char *id)
{
    psmon_t *trk, *next;

    PMIX_LIST_FOREACH_SAFE (trk, next, &trackers, psmon_t) {
        if (!PMIX_CHECK_PROCID_STRICT(&trk->requestor, requestor)) {
            continue;
        }
        if (NULL == id || (NULL != trk->id && 0 == strcmp(id, trk->id))) {
            stop_monitor(trk);
        }
    }
}

/* is proc a member of the monitor - of its process set as it stands
 * now, which may have grown since the monitor started, or one of its
 * targets? A member given with a wildcard rank covers its whole job */
static bool is_member(const psmon_t *trk, const pmix_proc_t *proc)
{
    const prte_pmix_server_pset_t *ps;
    const pmix_proc_t *members;
    size_t n, nmembers;

    if (NULL != trk->pset) {
        ps = find_pset(trk->pset);
        if (NULL == ps) {
            return false;
        }
        members = ps->members;
        nmembers = ps->num_members;
    } else {
        members = trk->targets;
        nmembers = trk->ntargets;
    }
    for (n = 0; n < nmembers; n++) {
        if (PMIX_CHECK_PROCID(&members[n], proc)) {
            return true;
        }
    }
    return false;
}

/* a process provides metrics: they count toward every monitor it is a
 * member of */
static void provide_metrics(const pmix_proc_t *provider, pmix_info_t *info, size_t ninfo)
{
    psmon_t *trk;
    psmon_part_t *p;
    size_t n;

    PMIX_LIST_FOREACH (trk, &trackers, psmon_t) {
        if (!is_member(trk, provider)) {
            continue;
        }
        p = find_part(&trk->provided, provider);
        if (NULL == p) {
            p = PMIX_NEW(psmon_part_t);
            PMIX_XFER_PROCID(&p->who, provider);
            pmix_list_append(&trk->provided, &p->super);
        } else if (NULL != p->info) {
            PMIX_INFO_FREE(p->info, p->ninfo);
        }
        p->ninfo = ninfo;
        PMIX_INFO_CREATE(p->info, ninfo);
        for (n = 0; n < ninfo; n++) {
            PMIX_INFO_XFER(&p->info[n], &info[n]);
        }
        trk->fresh = true;
    }
}

static void record_sample(pmix_rank_t daemon, uint32_t mid, size_t nprocs,
                          pmix_info_t *info, size_t ninfo)
{
    psmon_t *trk;
    psmon_part_t *p;

    PMIX_LIST_FOREACH (trk, &trackers, psmon_t) {
        if (trk->mid != mid) {
            continue;
        }
        PMIX_LIST_FOREACH (p, &trk->daemons, psmon_part_t) {
            if (p->who.rank != daemon) {
                continue;
            }
            if (NULL != p->info) {
                PMIX_INFO_FREE(p->info, p->ninfo);
            }
            p->info = info;
            p->ninfo = ninfo;
            p->nprocs = nprocs;
            trk->fresh = true;
            return;
        }
    }
    // the monitor was cancelled while the sample was on its way
    if (NULL != info) {
        PMIX_INFO_FREE(info, ninfo);
    }
}

/****    EVERY DAEMON    ****/

static void sample_start(uint32_t mid, uint32_t sample, pmix_proc_t *procs, size_t nprocs,
                         char **pkeys)
{
    psmon_local_t *loc;
    psmon_call_t *call;
    pmix_data_array_t *darray;
    pmix_info_t *fields;
    size_t n, nfields;
    pmix_status_t rc;

    loc = PMIX_NEW(psmon_local_t);
    loc->mid = mid;
    if (0 > pmix_asprintf(&loc->id, PSMON_ID_PREFIX "%u", mid)) {
        PMIX_RELEASE(loc);
        return;
    }
    loc->pkeys = pkeys;

    call = PMIX_NEW(psmon_call_t);
    /* the fields to sample - one is enough to keep the samples coming
     * when the requestor asked for no measured metric */
    nfields = (NULL == pkeys) ? 1 : (size_t) PMIx_Argv_count(pkeys);
    PMIX_DATA_ARRAY_CREATE(darray, nfields, PMIX_INFO);
    fields = (pmix_info_t *) darray->array;
    for (n = 0; n < nfields; n++) {
        PMIX_INFO_LOAD(&fields[n], (NULL == pkeys) ? PMIX_PROC_PERCENT_CPU : pkeys[n],
                       NULL, PMIX_BOOL);
    }
    PMIX_INFO_LOAD(&call->monitor, PMIX_MONITOR_PROC_RESOURCE_USAGE, darray, PMIX_DATA_ARRAY);
    PMIX_DATA_ARRAY_FREE(darray);

    call->ndirs = 4;
    PMIX_INFO_CREATE(call->dirs, call->ndirs);
    PMIX_INFO_LOAD(&call->dirs[0], PMIX_MONITOR_ID, loc->id, PMIX_STRING);
    PMIX_INFO_LOAD(&call->dirs[1], PMIX_MONITOR_RESOURCE_RATE, &sample, PMIX_UINT32);
    PMIX_DATA_ARRAY_CREATE(darray, nprocs, PMIX_PROC);
    memcpy(darray->array, procs, nprocs * sizeof(pmix_proc_t));
    PMIX_INFO_LOAD(&call->dirs[2], PMIX_MONITOR_TARGET_PROCS, darray, PMIX_DATA_ARRAY);
    PMIX_DATA_ARRAY_FREE(darray);
    PMIX_INFO_LOAD(&call->dirs[3], PMIX_MONITOR_LOCAL_ONLY, NULL, PMIX_BOOL);

    rc = PMIx_Process_monitor_nb(&call->monitor, PMIX_MONITOR_RESUSAGE_UPDATE,
                                 call->dirs, call->ndirs, call_complete, call);
    if (PMIX_SUCCESS != rc) {
        PMIX_ERROR_LOG(rc);
        PMIX_RELEASE(call);
        PMIX_RELEASE(loc);
        return;
    }
    pmix_list_append(&locals, &loc->super);
}

static void sample_stop(uint32_t mid)
{
    psmon_local_t *loc;
    psmon_call_t *call;
    pmix_status_t rc;

    PMIX_LIST_FOREACH (loc, &locals, psmon_local_t) {
        if (loc->mid != mid) {
            continue;
        }
        call = PMIX_NEW(psmon_call_t);
        PMIX_INFO_LOAD(&call->monitor, PMIX_MONITOR_CANCEL, loc->id, PMIX_STRING);
        call->ndirs = 1;
        PMIX_INFO_CREATE(call->dirs, call->ndirs);
        PMIX_INFO_LOAD(&call->dirs[0], PMIX_MONITOR_LOCAL_ONLY, NULL, PMIX_BOOL);
        rc = PMIx_Process_monitor_nb(&call->monitor, PMIX_SUCCESS, call->dirs, call->ndirs,
                                     call_complete, call);
        if (PMIX_SUCCESS != rc) {
            PMIX_ERROR_LOG(rc);
            PMIX_RELEASE(call);
        }
        pmix_list_remove_item(&locals, &loc->super);
        PMIX_RELEASE(loc);
        return;
    }
}

/* sum one pstat sample of our local members per field, and send it on */
static void process_sample(int fd, short args, void *cbdata)
{
    psmon_caddy_t *cd = (psmon_caddy_t *) cbdata;
    psmon_local_t *loc;
    const pmix_info_t *iptr;
    pmix_info_t *proc;
    pmix_data_buffer_t *buf;
    pmix_data_array_t darray;
    void *ilist;
    double *sums, d;
    const char **strs;
    size_t n, m, nkeys, nprocs = 0, nproc;
    uint8_t cmd = PSMON_SAMPLE;
    pmix_status_t rc;
    PRTE_HIDE_UNUSED_PARAMS(fd, args);

    PMIX_ACQUIRE_OBJECT(cd);
    iptr = find_info(cd->info, cd->ninfo, PMIX_MONITOR_ID);
    loc = NULL;
    if (NULL != iptr && PMIX_STRING == iptr->value.type) {
        PMIX_LIST_FOREACH (loc, &locals, psmon_local_t) {
            if (0 == strcmp(loc->id, iptr->value.data.string)) {
                break;
            }
        }
        if (&loc->super == pmix_list_get_end(&locals)) {
            loc = NULL;
        }
    }
    if (NULL == loc) {
        // stopped while the sample was on its way
        PMIX_RELEASE(cd);
        return;
    }

    nkeys = (size_t) PMIx_Argv_count(loc->pkeys);
    sums = (double *) calloc(nkeys + 1, sizeof(double));
    strs = (const char **) calloc(nkeys + 1, sizeof(char *));
    for (n = 0; n < cd->ninfo; n++) {
        if (!PMIx_Check_key(cd->info[n].key, PMIX_PROC_RESOURCE_USAGE) ||
            PMIX_DATA_ARRAY != cd->info[n].value.type ||
            NULL == cd->info[n].value.data.darray ||
            PMIX_INFO != cd->info[n].value.data.darray->type) {
            continue;
        }
        proc = (pmix_info_t *) cd->info[n].value.data.darray->array;
        nproc = cd->info[n].value.data.darray->size;
        ++nprocs;
        for (m = 0; m < nkeys; m++) {
            iptr = find_info(proc, nproc, loc->pkeys[m]);
            if (NULL == iptr) {
                continue;
            }
            if (PMIX_STRING == iptr->value.type) {
                if (NULL == strs[m]) {
                    strs[m] = iptr->value.data.string;
                }
            } else if (value_to_double(&iptr->value, &d)) {
                sums[m] += d;
            }
        }
    }

    pmix_output_verbose(5, prte_pmix_server_globals.output,
                        "%s pset monitor %u: sample of %d local members, %d fields, first sum %f",
                        PRTE_NAME_PRINT(PRTE_PROC_MY_NAME), loc->mid, (int) nprocs, (int) nkeys,
                        (0 < nkeys) ? sums[0] : 0.0);
    ilist = PMIx_Info_list_start();
    for (m = 0; m < nkeys; m++) {
        if (NULL != strs[m]) {
            PMIx_Info_list_add(ilist, loc->pkeys[m], strs[m], PMIX_STRING);
        } else {
            PMIx_Info_list_add(ilist, loc->pkeys[m], &sums[m], PMIX_DOUBLE);
        }
    }
    rc = PMIx_Info_list_convert(ilist, &darray);
    PMIx_Info_list_release(ilist);
    free(sums);
    free(strs);
    if (PMIX_SUCCESS != rc && PMIX_ERR_EMPTY != rc) {
        PMIX_ERROR_LOG(rc);
        PMIX_DATA_ARRAY_DESTRUCT(&darray);
        PMIX_RELEASE(cd);
        return;
    }
    if (PMIX_ERR_EMPTY == rc) {
        darray.size = 0;
    }

    PMIX_DATA_BUFFER_CREATE(buf);
    rc = PMIx_Data_pack(NULL, buf, &cmd, 1, PMIX_UINT8);
    if (PMIX_SUCCESS == rc) {
        rc = PMIx_Data_pack(NULL, buf, &loc->mid, 1, PMIX_UINT32);
    }
    if (PMIX_SUCCESS == rc) {
        rc = PMIx_Data_pack(NULL, buf, &nprocs, 1, PMIX_SIZE);
    }
    if (PMIX_SUCCESS == rc) {
        rc = PMIx_Data_pack(NULL, buf, &darray.size, 1, PMIX_SIZE);
    }
    if (PMIX_SUCCESS == rc && 0 < darray.size) {
        rc = PMIx_Data_pack(NULL, buf, darray.array, darray.size, PMIX_INFO);
    }
    PMIX_DATA_ARRAY_DESTRUCT(&darray);
    PMIX_RELEASE(cd);
    if (PMIX_SUCCESS != rc) {
        PMIX_ERROR_LOG(rc);
        PMIX_DATA_BUFFER_RELEASE(buf);
        return;
    }
    send_to(PRTE_PROC_MY_HNP->rank, buf, PRTE_RML_TAG_PSET_MONITOR_UPDATE);
}

/* PMIx delivers each periodic sample of our pstat monitors here, on its
 * own progress thread */
void prte_pmix_server_pset_monitor_update_handler(size_t evhdlr_registration_id,
                                                  pmix_status_t status,
                                                  const pmix_proc_t *source,
                                                  pmix_info_t info[], size_t ninfo,
                                                  pmix_info_t results[], size_t nresults,
                                                  pmix_event_notification_cbfunc_fn_t cbfunc,
                                                  void *cbdata)
{
    psmon_caddy_t *cd;
    const pmix_info_t *iptr;
    size_t n;
    PRTE_HIDE_UNUSED_PARAMS(evhdlr_registration_id, status, source, results, nresults);

    iptr = find_info(info, ninfo, PMIX_MONITOR_ID);
    if (NULL == iptr || PMIX_STRING != iptr->value.type || NULL == iptr->value.data.string ||
        0 != strncmp(iptr->value.data.string, PSMON_ID_PREFIX, strlen(PSMON_ID_PREFIX))) {
        // not one of ours
        if (NULL != cbfunc) {
            cbfunc(PMIX_SUCCESS, NULL, 0, NULL, NULL, cbdata);
        }
        return;
    }

    cd = PMIX_NEW(psmon_caddy_t);
    cd->ninfo = ninfo;
    PMIX_INFO_CREATE(cd->info, ninfo);
    for (n = 0; n < ninfo; n++) {
        PMIX_INFO_XFER(&cd->info[n], &info[n]);
    }
    prte_event_set(prte_event_base, &cd->ev, -1, PRTE_EV_WRITE, process_sample, cd);
    PMIX_POST_OBJECT(cd);
    prte_event_active(&cd->ev, PRTE_EV_WRITE, 1);

    if (NULL != cbfunc) {
        cbfunc(PMIX_EVENT_ACTION_COMPLETE, NULL, 0, NULL, NULL, cbdata);
    }
}

/****    RML RECEIVES    ****/

void prte_pmix_server_process_pset_monitor_request(int status, pmix_proc_t *sender,
                                                   pmix_data_buffer_t *buffer,
                                                   prte_rml_tag_t tg, void *cbdata)
{
    uint8_t cmd;
    int32_t cnt = 1, nkeys;
    pmix_proc_t proc, *procs = NULL;
    pmix_info_t *info = NULL;
    size_t ninfo = 0, nprocs;
    uint32_t mid, sample;
    char **pkeys = NULL;
    pmix_status_t rc;
    PRTE_HIDE_UNUSED_PARAMS(status, tg, cbdata);

    rc = PMIx_Data_unpack(NULL, buffer, &cmd, &cnt, PMIX_UINT8);
    if (PMIX_SUCCESS != rc) {
        PMIX_ERROR_LOG(rc);
        return;
    }

    switch (cmd) {
    case PSMON_START:
    case PSMON_CANCEL:
    case PSMON_PROVIDE:
        cnt = 1;
        rc = PMIx_Data_unpack(NULL, buffer, &proc, &cnt, PMIX_PROC);
        if (PMIX_SUCCESS == rc) {
            rc = unpack_infos(buffer, &info, &ninfo);
        }
        if (PMIX_SUCCESS != rc) {
            PMIX_ERROR_LOG(rc);
            return;
        }
        if (PSMON_START == cmd) {
            start_monitor(&proc, sender->rank, info, ninfo);
        } else if (PSMON_CANCEL == cmd) {
            // the cancel's info is the id, as a string that may be NULL
            cancel_monitors(&proc, (0 < ninfo && PMIX_STRING == info[0].value.type) ?
                                   info[0].value.data.string : NULL);
        } else {
            provide_metrics(&proc, info, ninfo);
        }
        if (NULL != info) {
            PMIX_INFO_FREE(info, ninfo);
        }
        break;

    case PSMON_SAMPLE_START:
        cnt = 1;
        rc = PMIx_Data_unpack(NULL, buffer, &mid, &cnt, PMIX_UINT32);
        if (PMIX_SUCCESS == rc) {
            cnt = 1;
            rc = PMIx_Data_unpack(NULL, buffer, &sample, &cnt, PMIX_UINT32);
        }
        if (PMIX_SUCCESS == rc) {
            cnt = 1;
            rc = PMIx_Data_unpack(NULL, buffer, &nprocs, &cnt, PMIX_SIZE);
        }
        if (PMIX_SUCCESS == rc && (0 == nprocs || !prte_pmix_count_fits(buffer, nprocs))) {
            rc = PMIX_ERR_BAD_PARAM;
        }
        if (PMIX_SUCCESS == rc) {
            PMIX_PROC_CREATE(procs, nprocs);
            cnt = (int32_t) nprocs;
            rc = PMIx_Data_unpack(NULL, buffer, procs, &cnt, PMIX_PROC);
        }
        if (PMIX_SUCCESS == rc) {
            cnt = 1;
            rc = PMIx_Data_unpack(NULL, buffer, &nkeys, &cnt, PMIX_INT32);
        }
        if (PMIX_SUCCESS == rc && 0 < nkeys) {
            if (!prte_pmix_count_fits(buffer, (size_t) nkeys)) {
                rc = PMIX_ERR_BAD_PARAM;
            } else {
                pkeys = (char **) calloc(nkeys + 1, sizeof(char *));
                cnt = nkeys;
                rc = PMIx_Data_unpack(NULL, buffer, pkeys, &cnt, PMIX_STRING);
            }
        }
        if (PMIX_SUCCESS != rc) {
            PMIX_ERROR_LOG(rc);
            PMIx_Argv_free(pkeys);
        } else {
            sample_start(mid, sample, procs, nprocs, pkeys);
        }
        if (NULL != procs) {
            PMIX_PROC_FREE(procs, nprocs);
        }
        break;

    case PSMON_SAMPLE_STOP:
        cnt = 1;
        rc = PMIx_Data_unpack(NULL, buffer, &mid, &cnt, PMIX_UINT32);
        if (PMIX_SUCCESS != rc) {
            PMIX_ERROR_LOG(rc);
            return;
        }
        sample_stop(mid);
        break;

    default:
        PRTE_ERROR_LOG(PRTE_ERR_BAD_PARAM);
        break;
    }
}

void prte_pmix_server_process_pset_monitor_update(int status, pmix_proc_t *sender,
                                                  pmix_data_buffer_t *buffer,
                                                  prte_rml_tag_t tg, void *cbdata)
{
    uint8_t cmd;
    int32_t cnt = 1;
    uint32_t mid;
    size_t nprocs, ninfo = 0;
    pmix_info_t *info = NULL;
    pmix_proc_t requestor;
    pmix_status_t rc;
    PRTE_HIDE_UNUSED_PARAMS(status, tg, cbdata);

    rc = PMIx_Data_unpack(NULL, buffer, &cmd, &cnt, PMIX_UINT8);
    if (PMIX_SUCCESS != rc) {
        PMIX_ERROR_LOG(rc);
        return;
    }

    if (PSMON_SAMPLE == cmd) {
        cnt = 1;
        rc = PMIx_Data_unpack(NULL, buffer, &mid, &cnt, PMIX_UINT32);
        if (PMIX_SUCCESS == rc) {
            cnt = 1;
            rc = PMIx_Data_unpack(NULL, buffer, &nprocs, &cnt, PMIX_SIZE);
        }
        if (PMIX_SUCCESS == rc) {
            rc = unpack_infos(buffer, &info, &ninfo);
        }
        if (PMIX_SUCCESS != rc) {
            PMIX_ERROR_LOG(rc);
            return;
        }
        record_sample(sender->rank, mid, nprocs, info, ninfo);
        return;
    }

    if (PSMON_ALERT == cmd) {
        cnt = 1;
        rc = PMIx_Data_unpack(NULL, buffer, &requestor, &cnt, PMIX_PROC);
        if (PMIX_SUCCESS == rc) {
            rc = unpack_infos(buffer, &info, &ninfo);
        }
        if (PMIX_SUCCESS != rc) {
            PMIX_ERROR_LOG(rc);
            return;
        }
        deliver_alert(&requestor, info, ninfo);
        if (NULL != info) {
            PMIX_INFO_FREE(info, ninfo);
        }
        return;
    }

    PRTE_ERROR_LOG(PRTE_ERR_BAD_PARAM);
}

/****    THE MONITOR UPCALL    ****/

static void remember_requestor(const pmix_proc_t *proc)
{
    psmon_requestor_t *r;

    PMIX_LIST_FOREACH (r, &requestors, psmon_requestor_t) {
        if (PMIX_CHECK_PROCID_STRICT(&r->proc, proc)) {
            return;
        }
    }
    r = PMIX_NEW(psmon_requestor_t);
    PMIX_XFER_PROCID(&r->proc, proc);
    pmix_list_append(&requestors, &r->super);
}

static void psmon_request(int fd, short args, void *cbdata)
{
    psmon_caddy_t *cd = (psmon_caddy_t *) cbdata;
    pmix_data_buffer_t *buf = NULL;
    psmon_spec_t spec;
    pmix_info_t id;
    pmix_status_t rc = PMIX_SUCCESS;
    PRTE_HIDE_UNUSED_PARAMS(fd, args);

    PMIX_ACQUIRE_OBJECT(cd);

    if (PMIx_Check_key(cd->monitor.key, PMIX_MONITOR_PSET)) {
        // answer here, where the requestor waits; the master acts
        rc = parse_start(&cd->proc, cd->info, cd->ninfo, &spec);
        if (PMIX_SUCCESS == rc) {
            buf = pack_request(PSMON_START, &cd->proc, cd->info, cd->ninfo);
            remember_requestor(&cd->proc);
        }
    } else if (PMIx_Check_key(cd->monitor.key, PMIX_SEND_PSET_MONITOR)) {
        buf = pack_request(PSMON_PROVIDE, &cd->proc, cd->info, cd->ninfo);
    } else if (PMIx_Check_key(cd->monitor.key, PMIX_MONITOR_CANCEL)) {
        // PMIx checked it is a string; a NULL one cancels them all
        PMIX_INFO_CONSTRUCT(&id);
        PMIX_INFO_LOAD(&id, PMIX_MONITOR_ID, cd->monitor.value.data.string, PMIX_STRING);
        buf = pack_request(PSMON_CANCEL, &cd->proc, &id, 1);
        PMIX_INFO_DESTRUCT(&id);
    } else {
        rc = PMIX_ERR_NOT_SUPPORTED;
    }
    if (NULL != buf) {
        send_to(PRTE_PROC_MY_HNP->rank, buf, PRTE_RML_TAG_PSET_MONITOR_REQ);
    }

    if (NULL != cd->cbfunc) {
        cd->cbfunc(rc, NULL, 0, cd->cbdata, NULL, NULL);
    }
    PMIX_RELEASE(cd);
}

/* the monitor upcall for the process set keys and for cancels (PMIx thread) */
pmix_status_t prte_pmix_server_pset_monitor_fn(const pmix_proc_t *requestor,
                                               const pmix_info_t *monitor, pmix_status_t error,
                                               const pmix_info_t directives[], size_t ndirs,
                                               pmix_info_cbfunc_t cbfunc, void *cbdata)
{
    psmon_caddy_t *cd;
    size_t n;
    PRTE_HIDE_UNUSED_PARAMS(error);

    if (PMIx_Check_key(monitor->key, PMIX_MONITOR_CANCEL) &&
        PMIX_STRING != monitor->value.type) {
        return PMIX_ERR_BAD_PARAM;
    }

    cd = PMIX_NEW(psmon_caddy_t);
    PMIX_XFER_PROCID(&cd->proc, requestor);
    PMIX_INFO_XFER(&cd->monitor, monitor);
    if (0 < ndirs) {
        cd->ninfo = ndirs;
        PMIX_INFO_CREATE(cd->info, ndirs);
        for (n = 0; n < ndirs; n++) {
            PMIX_INFO_XFER(&cd->info[n], &directives[n]);
        }
    }
    cd->cbfunc = cbfunc;
    cd->cbdata = cbdata;
    prte_event_set(prte_event_base, &cd->ev, -1, PRTE_EV_WRITE, psmon_request, cd);
    PMIX_POST_OBJECT(cd);
    prte_event_active(&cd->ev, PRTE_EV_WRITE, 1);
    return PMIX_SUCCESS;
}

/* a requestor that departs takes its monitors with it */
void prte_pmix_server_pset_monitor_departed(const pmix_proc_t *proc)
{
    psmon_requestor_t *r;
    pmix_data_buffer_t *buf;
    pmix_info_t id;

    PMIX_LIST_FOREACH (r, &requestors, psmon_requestor_t) {
        if (!PMIX_CHECK_PROCID_STRICT(&r->proc, proc)) {
            continue;
        }
        pmix_list_remove_item(&requestors, &r->super);
        PMIX_RELEASE(r);
        PMIX_INFO_CONSTRUCT(&id);
        PMIX_INFO_LOAD(&id, PMIX_MONITOR_ID, NULL, PMIX_STRING);
        buf = pack_request(PSMON_CANCEL, proc, &id, 1);
        PMIX_INFO_DESTRUCT(&id);
        if (NULL != buf) {
            send_to(PRTE_PROC_MY_HNP->rank, buf, PRTE_RML_TAG_PSET_MONITOR_REQ);
        }
        return;
    }
}

void prte_pmix_server_pset_monitor_finalize(void)
{
    PMIX_LIST_DESTRUCT(&trackers);
    PMIX_LIST_DESTRUCT(&locals);
    PMIX_LIST_DESTRUCT(&requestors);
}

#endif /* PRTE_PMIX_PSET_MONITOR */
