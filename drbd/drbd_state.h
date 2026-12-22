/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef DRBD_STATE_H
#define DRBD_STATE_H

#include "drbd_protocol.h"

struct drbd_resource;
struct drbd_device;
struct drbd_connection;
struct drbd_peer_device;
struct drbd_work;
struct twopc_request;

/**
 * DOC: DRBD State macros
 *
 * These macros are used to express state changes in easily readable form.
 */
#define role_MASK R_MASK
#define peer_MASK R_MASK
#define disk_MASK D_MASK
#define pdsk_MASK D_MASK
#define conn_MASK C_MASK
#define susp_MASK 1
#define user_isp_MASK 1
#define aftr_isp_MASK 1
#define susp_nod_MASK 1
#define susp_fen_MASK 1

enum chg_state_flags {
	CS_HARD          = 1 << 0, /* Forced state change, such as a connection loss */
	CS_VERBOSE       = 1 << 1,
	CS_WAIT_COMPLETE = 1 << 2,
	CS_SERIALIZE     = 1 << 3,
	CS_ALREADY_SERIALIZED = 1 << 4, /* resource->state_sem already taken */
	CS_LOCAL_ONLY    = 1 << 5, /* Do not consider a cluster-wide state change */
	CS_PREPARE	 = 1 << 6,
	CS_PREPARED	 = 1 << 7,
	CS_ABORT	 = 1 << 8,
	CS_TWOPC	 = 1 << 9,
	CS_IGN_OUTD_FAIL = 1 << 10,
	CS_DONT_RETRY    = 1 << 11, /* Disable internal retry. Caller has a retry loop */
	CS_FORCE_RECALC  = 1 << 13, /* Force re-evaluation of state logic */
	CS_CLUSTER_WIDE  = 1 << 14, /* Make this a cluster wide state change! */
	CS_FP_LOCAL_UP_TO_DATE = 1 << 15, /* force promotion by making local disk state up_to_date */
	CS_FP_OUTDATE_PEERS = 1 << 16, /* force promotion by marking unknown peers as outdated */
	CS_FS_IGN_OPENERS = 1 << 17, /* force demote, ignore openers */
	CS_FORCE_ROLE    = 1 << 18, /* drbd_set_role(): the user forces the role change */
	CS_NO_SIGNALS    = 1 << 19, /* implicit change: ignore the caller's signals */
	CS_LOST_PEER     = 1 << 20, /* twopc_after_lost_peer(): recomputes, requests nothing */
};

void drbd_resume_al(struct drbd_device *device);
void drbd_flush_connect_prepared(struct drbd_resource *resource, int node_a, int node_b);
void drbd_flush_connect_committed(struct drbd_resource *resource);

enum drbd_disk_state conn_highest_disk(struct drbd_connection *connection);
enum drbd_disk_state conn_highest_pdsk(struct drbd_connection *connection);

void state_change_lock(struct drbd_resource *resource,
		       unsigned long *irq_flags, enum chg_state_flags flags);
void state_change_unlock(struct drbd_resource *resource,
			 unsigned long *irq_flags);

void begin_state_change(struct drbd_resource *resource,
			unsigned long *irq_flags, enum chg_state_flags flags);
enum drbd_state_rv end_state_change(struct drbd_resource *resource,
				    unsigned long *irq_flags, const char *tag);
void abort_state_change(struct drbd_resource *resource,
			unsigned long *irq_flags);
void abort_state_change_locked(struct drbd_resource *resource);

void begin_state_change_locked(struct drbd_resource *resource,
			       enum chg_state_flags flags);
enum drbd_state_rv end_state_change_locked(struct drbd_resource *resource,
					   const char *tag);

void clear_remote_state_change(struct drbd_resource *resource);
void __clear_remote_state_change(struct drbd_resource *resource);


enum which_state;
bool drbd_all_peer_replication(struct drbd_device *device, enum which_state which);
union drbd_state drbd_get_device_state(struct drbd_device *device,
				       enum which_state which);
union drbd_state drbd_get_peer_device_state(struct drbd_peer_device *peer_device,
					    enum which_state which);

/* Retry the state change until it is no longer refused as transient.
 *
 * A transient state is left by further state changes on the resource, and a
 * connect handshake takes more than one two-phase commit, so there is no useful
 * bound on how long a legitimate wait lasts. Wait for as long as the resource
 * keeps committing state changes; give up once none was committed for two
 * two-phase-commit timeouts, and return SS_TIMEOUT. Two, not one, so that a
 * commit landing just after the deadline does not end the wait. The callers
 * that matter hold resource->state_sem across this, so waiting with no bound at
 * all also blocks this node's own connect attempts.
 */
#define __stable_state_change(resource, change_state, wait_timeout) ({		\
	struct drbd_resource *__resource = (resource);				\
	enum drbd_state_rv __rv;						\
										\
	for (;;) {								\
		long __to = 2 * twopc_timeout(__resource);			\
		unsigned int __seq = READ_ONCE(__resource->state_change_seq);	\
		long __t = wait_timeout(__resource->state_wait,			\
			(__rv = (change_state)) != SS_IN_TRANSIENT_STATE, __to); \
		if (__t < 0) {							\
			__rv = -SS_UNKNOWN_ERROR;				\
			break;							\
		}								\
		if (__t > 0)							\
			break;							\
		if (__seq == READ_ONCE(__resource->state_change_seq)) {		\
			drbd_warn(__resource,					\
				  "State change refused as transient, no state change in %ums\n", \
				  jiffies_to_msecs(__to));			\
			__rv = SS_TIMEOUT;					\
			break;							\
		}								\
	}									\
	(int)__rv;								\
})

#define stable_state_change(resource, change_state) \
	__stable_state_change(resource, change_state, wait_event_interruptible_timeout)

/* For a change made with CS_NO_SIGNALS. */
#define stable_state_change_no_signals(resource, change_state) \
	__stable_state_change(resource, change_state, wait_event_timeout)

void nested_twopc_work(struct work_struct *work);
void drbd_maybe_cluster_wide_reply(struct drbd_resource *resource);
enum drbd_state_rv nested_twopc_request(struct drbd_resource *resource,
					struct twopc_request *request,
					const u8 *fwd, unsigned int fwd_size);
bool drbd_twopc_between_peer_and_me(struct drbd_connection *connection);
bool cluster_wide_reply_ready(struct drbd_resource *resource);

enum drbd_state_rv change_role(struct drbd_resource *resource,
			       enum drbd_role role,
			       enum chg_state_flags flags, const char *tag,
			       const char **err_str);

void __change_io_susp_user(struct drbd_resource *resource, bool value);
enum drbd_state_rv change_io_susp_user(struct drbd_resource *resource,
				       bool value, enum chg_state_flags flags);
void __change_io_susp_no_data(struct drbd_resource *resource, bool value);
void __change_io_susp_fencing(struct drbd_connection *connection, bool value);
void __change_io_susp_quorum(struct drbd_resource *resource, bool value);

void __change_disk_state(struct drbd_device *device,
			 enum drbd_disk_state disk_state);
void __downgrade_disk_states(struct drbd_resource *resource,
			     enum drbd_disk_state disk_state);
enum drbd_state_rv change_disk_state(struct drbd_device *device,
				     enum drbd_disk_state disk_state,
				     enum chg_state_flags flags,
				     const char *tag, const char **err_str);

void __change_cstate(struct drbd_connection *connection,
		     enum drbd_conn_state cstate);
enum drbd_state_rv change_cstate_tag(struct drbd_connection *connection,
				     enum drbd_conn_state cstate,
				     enum chg_state_flags flags,
				     const char *tag, const char **err_str);
static inline enum drbd_state_rv change_cstate(struct drbd_connection *connection,
					       enum drbd_conn_state cstate,
					       enum chg_state_flags flags)
{
	return change_cstate_tag(connection, cstate, flags, NULL, NULL);
}

void __change_peer_role(struct drbd_connection *connection,
			enum drbd_role peer_role);

void __change_repl_state(struct drbd_peer_device *peer_device,
			 enum drbd_repl_state repl_state);
enum drbd_state_rv change_repl_state(struct drbd_peer_device *peer_device,
				     enum drbd_repl_state new_repl_state,
				     enum chg_state_flags flags,
				     const char *tag);
enum drbd_state_rv stable_change_repl_state(struct drbd_peer_device *peer_device,
					    enum drbd_repl_state repl_state,
					    enum chg_state_flags flags,
					    const char *tag);

void __change_peer_disk_state(struct drbd_peer_device *peer_device,
			      enum drbd_disk_state disk_state);
void drbd_peer_reports_sync_target(struct drbd_peer_device *peer_device);
void __downgrade_peer_disk_states(struct drbd_connection *connection,
				  enum drbd_disk_state disk_state);
void __outdate_myself(struct drbd_resource *resource);
enum drbd_state_rv change_peer_disk_state(struct drbd_peer_device *peer_device,
					  enum drbd_disk_state disk_state,
					  enum chg_state_flags flags,
					  const char *tag);

void __change_resync_susp_user(struct drbd_peer_device *peer_device,
			       bool value);
enum drbd_state_rv change_resync_susp_user(struct drbd_peer_device *peer_device,
					   bool value,
					   enum chg_state_flags flags);
void __change_resync_susp_peer(struct drbd_peer_device *peer_device,
			       bool value);
void __change_resync_susp_dependency(struct drbd_peer_device *peer_device,
				     bool value);
void __change_resync_susp_max_parallel(struct drbd_peer_device *peer_device,
				       bool value);
void apply_connect(struct drbd_connection *connection, bool commit);

struct drbd_work;

bool resource_is_suspended(struct drbd_resource *resource,
			   enum which_state which);
bool is_suspended_fen(struct drbd_resource *resource, enum which_state which);
int scnprintf_io_suspend_flags(char *buffer, size_t size,
			       struct drbd_resource *resource,
			       enum which_state which);

enum dds_flags;
enum determine_dev_size;
struct drbd_resize_parms;

enum determine_dev_size
change_cluster_wide_device_size(struct drbd_device *device,
				sector_t local_max_size,
				uint64_t new_user_size,
				enum dds_flags dds_flags,
				bool automatic,
				struct drbd_resize_parms *rs);

bool drbd_data_accessible(struct drbd_device *device, enum which_state which);
bool drbd_res_data_accessible(struct drbd_resource *resource);


void drbd_empty_twopc_work_fn(struct work_struct *work);
void drbd_resume_twopc_work_fn(struct work_struct *work);
#endif
