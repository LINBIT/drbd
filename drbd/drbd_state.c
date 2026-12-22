// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 1999-2008, Philipp Reisner <philipp.reisner@linbit.com>.
 * Copyright (C) 2002-2008, Lars Ellenberg <lars.ellenberg@linbit.com>.
 * Copyright (C) 2001-2008, LINBIT Information Technologies GmbH.
 * Copyright (C) 2008, LINBIT HA-Solutions GmbH.
 */

#include <linux/random.h>
#include <linux/jiffies.h>
#include "drbd_int.h"
#include "drbd_protocol.h"
#include "drbd_req.h"
#include "drbd_state_change.h"


struct after_state_change_work {
	struct drbd_work w;
	struct drbd_state_change *state_change;
	struct completion *done;
};

struct quorum_info {
	int up_to_date;
	int present;
	int voters;
	int quorum_at;
	int min_redundancy_at;
};

struct quorum_detail {
	int up_to_date;
	int present;
	int outdated;
	int diskless;
	int missing_diskless;
	int quorumless;
	int unknown;
	int quorate_peers;
};

struct change_context {
	struct drbd_resource *resource;
	int vnr;
	union drbd_state mask;
	union drbd_state val;
	int target_node_id;
	enum chg_state_flags flags;
	bool change_local_state_last;
	const char **err_str;
};

enum change_phase {
	PH_LOCAL_COMMIT,
	PH_PREPARE,
	PH_84_COMMIT,
	PH_COMMIT,
};

struct change_disk_state_context {
	struct change_context context;
	struct drbd_device *device;
};

static bool lost_contact_to_peer_data(enum drbd_disk_state *peer_disk_state);
static bool peer_returns_diskless(struct drbd_peer_device *peer_device,
				  enum drbd_disk_state os, enum drbd_disk_state ns);
static void print_state_change(struct drbd_resource *resource, const char *prefix, const char *tag);
#define FSC_RESUME_WALK		1
#define FSC_RESTART_SUSPENDED	2
static unsigned int finish_state_change(struct drbd_resource *, const char *tag);
static int w_after_state_change(struct drbd_work *w, int unused);
static enum drbd_state_rv is_valid_soft_transition(struct drbd_resource *);
static enum drbd_state_rv is_valid_transition(struct drbd_resource *resource);
static void sanitize_state(struct drbd_resource *resource);
static void ensure_exposed_data_uuid(struct drbd_device *device);
static enum drbd_state_rv change_peer_state(struct drbd_connection *, int, union drbd_state,
					    union drbd_state, unsigned long *);
static void check_wrongly_set_mdf_exists(struct drbd_device *);
static void update_members(struct drbd_resource *resource);
static bool calc_data_accessible(struct drbd_state_change *state_change, int n_device,
				 enum which_state which);

static const char * const gen_obl_state_names[] = {
	[GEN_OBL_NONE] = "NONE",
	[GEN_OBL_ARMED] = "ARMED",
	[GEN_OBL_MINTING] = "MINTING",
	[GEN_OBL_UNCONFIRMED] = "UNCONFIRMED",
	[GEN_OBL_DISCHARGED] = "DISCHARGED",
	[GEN_OBL_PARKED] = "PARKED",
};

static const char * const gen_obl_reason_names[GEN_OBL_REASON_COUNT] = {
	"peer-data-lost",
	"peer-returned-diskless",
	"peer-disk-failed",
	"own-disk-failed",
	"promoted",
	"ahead",
	"pre-110",
	"completion-decided",
};

/* Render an obligation word as "ARMED(peer-data-lost,promoted)".  The reason
 * set of a met obligation lingers in the word; it describes an obligation, so
 * show it only while there is one.
 */
void drbd_gen_obligation_str(u32 obligation, char *buf, size_t size)
{
	enum drbd_gen_obl_state state = obligation & GEN_OBL_STATE_MASK;
	u16 reasons = obligation >> GEN_OBL_REASON_SHIFT;
	const char *sep = "(";
	size_t len = 0;
	int i;

	len += scnprintf(buf + len, size - len, "%s", gen_obl_state_names[state]);
	if (state == GEN_OBL_NONE)
		return;

	for (i = 0; i < GEN_OBL_REASON_COUNT; i++) {
		if (!(reasons & (1 << i)))
			continue;
		len += scnprintf(buf + len, size - len, "%s%s", sep, gen_obl_reason_names[i]);
		sep = ",";
	}
	if (obligation & GEN_OBL_MATERIALIZED) {
		len += scnprintf(buf + len, size - len, "%smaterialized", sep);
		sep = ",";
	}
	if (obligation & GEN_OBL_REARM_PENDING) {
		len += scnprintf(buf + len, size - len, "%srearm-pending", sep);
		sep = ",";
	}
	if (sep[0] == ',')
		scnprintf(buf + len, size - len, ")");
}

/* The single place that changes device->gen_obligation.
 *
 * Move to state @to if the current state is one of @from_states, and merge
 * @reasons into the reason set.  Reasons given while there is no obligation
 * replace the lingering set of the previous one; an empty @reasons keeps what
 * is recorded, which is what re-arming an obligation whose mint could not run
 * wants.  @aux are auxiliary bits to set, and only apply when the state moves.
 * Returns whether the state moved.
 *
 * A divergence-start event that arrives while the mint of an earlier obligation
 * runs, or while its generation waits to be confirmed, is a second obligation:
 * the running generation cannot cover it, because it may already be exposed to
 * the peers.  Record it as GEN_OBL_REARM_PENDING and let the discharge of the
 * running one land in ARMED instead, so it is minted next.  Such an arm is the
 * caller whose @from_states include NONE.
 *
 * GEN_OBL_MATERIALIZED describes one obligation, the way the reason set does,
 * and is cleared where that set is: when a fresh obligation arms out of a met
 * state, and on the re-arm path above, which arms a fresh one without passing
 * through a met state.  It survives everywhere else, so that an obligation
 * whose mint failed keeps it.  Unlike a reason bit it is decisive -- it makes
 * the mint mandatory -- so it must never be inherited by the next obligation.
 *
 * It is also the one @aux bit that applies without the state moving, and only
 * out of MINTING: a completion decision taken while the mint executor runs is
 * a fact about that obligation, and the executor's own exit is what reads the
 * attribute.  Moving the state there instead would release the obligation
 * under a running executor, whose exit then no longer matches -- which is why
 * MINTING is not in GEN_OBL_MATERIALIZE_FROM.
 */
bool drbd_gen_obligation_transition(struct drbd_device *device, unsigned int from_states,
				    enum drbd_gen_obl_state to, u16 reasons, u32 aux)
{
	char from_str[GEN_OBL_STR_MAX], to_str[GEN_OBL_STR_MAX];
	enum drbd_gen_obl_state state;
	unsigned long irq_flags;
	u32 old, new;
	bool moved;

	spin_lock_irqsave(&device->gen_obligation_lock, irq_flags);
	old = device->gen_obligation;
	state = old & GEN_OBL_STATE_MASK;
	moved = GEN_OBL_IN(state) & from_states;

	new = old;
	if (reasons) {
		if (state == GEN_OBL_NONE || state == GEN_OBL_DISCHARGED)
			new &= ~(GEN_OBL_REASON_MASK | GEN_OBL_MATERIALIZED);
		new |= (u32)reasons << GEN_OBL_REASON_SHIFT;
	}
	if (!moved && (from_states & GEN_OBL_IN(GEN_OBL_NONE)) &&
	    (state == GEN_OBL_MINTING || state == GEN_OBL_UNCONFIRMED))
		new |= GEN_OBL_REARM_PENDING;
	if ((aux & GEN_OBL_MATERIALIZED) && state == GEN_OBL_MINTING)
		new |= GEN_OBL_MATERIALIZED;
	if (moved && to == GEN_OBL_DISCHARGED && (new & GEN_OBL_REARM_PENDING)) {
		new &= ~(GEN_OBL_REARM_PENDING | GEN_OBL_MATERIALIZED);
		to = GEN_OBL_ARMED;
	}
	if (moved)
		new = (new & ~GEN_OBL_STATE_MASK) | to | aux;
	if (new != old) {
		drbd_gen_obligation_str(old, from_str, sizeof(from_str));
		drbd_gen_obligation_str(new, to_str, sizeof(to_str));
		WRITE_ONCE(device->gen_obligation, new);
	}
	spin_unlock_irqrestore(&device->gen_obligation_lock, irq_flags);

	if (new != old)
		dynamic_drbd_dbg(device, "gen-obligation: %s -> %s\n", from_str, to_str);

	return moved;
}

/* A divergence-start event obliges this volume to start a new data
 * generation before it admits further writes.  Arming while an earlier
 * obligation is being minted or waits for its confirmation records
 * GEN_OBL_REARM_PENDING, see drbd_gen_obligation_transition().
 *
 * PARKED is deliberately not in the from-set: while writers fail fast there is
 * nothing to separate from anything, so a further event only merges its reason
 * and the volume stays parked until write admission returns.
 */
void drbd_gen_obligation_arm(struct drbd_device *device, u16 reasons)
{
	drbd_gen_obligation_transition(device,
				       GEN_OBL_IN(GEN_OBL_NONE) | GEN_OBL_IN(GEN_OBL_ARMED) |
				       GEN_OBL_IN(GEN_OBL_DISCHARGED),
				       GEN_OBL_ARMED, reasons, 0);
}

/* Where an obligation lands that is kept rather than met: parked while writers
 * fail fast (io-error policy), because the data set does not change and no
 * generation is owed for that span; armed otherwise.  A materialized
 * obligation is about writes that already completed to the application, and no
 * policy on later writes undoes those, so it stays armed.
 */
static enum drbd_gen_obl_state gen_obligation_retained_state(struct drbd_device *device)
{
	if (device->cached_err_io && !drbd_gen_obligation_materialized(device))
		return GEN_OBL_PARKED;

	return GEN_OBL_ARMED;
}

/* The io-error policy took effect for this volume: park the obligation. */
static void gen_obligation_park(struct drbd_device *device)
{
	drbd_gen_obligation_transition(device, GEN_OBL_IN(GEN_OBL_ARMED),
				       gen_obligation_retained_state(device), 0, 0);
}

/* Write admission returned, so the data set can change again and the parked
 * obligation is owed.  Dispatch its mint here rather than leave it to the
 * first write: the generation separates the writes to come from every peer
 * that may be missing some.
 */
static void gen_obligation_unpark(struct drbd_device *device)
{
	if (drbd_gen_obligation_transition(device, GEN_OBL_IN(GEN_OBL_PARKED),
					   GEN_OBL_ARMED, 0, 0) &&
	    drbd_gen_obligation_mint_start(device))
		drbd_device_post_work(device, MAKE_NEW_CUR_UUID);
}

/* This node decides to complete writes to the application although acks of a
 * replica it lost are missing.  The divergence is a fact
 * from that decision on: the obligation is not voidable any more, its mint is
 * mandatory, and no io-error policy on future writes drops it.  A parked
 * obligation materializes as well and leaves the park: the policy governs the
 * writes to come, not the ones that already completed.  One whose mint is
 * running takes the attribute where it stands, see
 * drbd_gen_obligation_transition().  Returns whether the state moved.
 */
bool drbd_gen_obligation_materialize(struct drbd_device *device)
{
	return drbd_gen_obligation_transition(device, GEN_OBL_MATERIALIZE_FROM,
					      GEN_OBL_ARMED, GEN_OBL_COMPLETION_DECIDED,
					      GEN_OBL_MATERIALIZED);
}

/* Void the obligation: the caller must hold the proof that no generation is
 * owed.  Refused while the mint executor runs -- it owns the obligation until
 * it reports the outcome.  A parked obligation is latent by construction, so
 * a proof about a latent one covers it as well; without this its callers
 * would leave it behind to be minted at the unpark, for writes that never
 * happened.
 */
bool drbd_gen_obligation_void(struct drbd_device *device)
{
	return drbd_gen_obligation_transition(device,
					      GEN_OBL_IN(GEN_OBL_ARMED) |
					      GEN_OBL_IN(GEN_OBL_PARKED),
					      GEN_OBL_NONE, 0, 0);
}

/* This volume adopts the peer's current UUID.  That adopted current is the new
 * data generation, and the peer it comes from confirms it, so the obligation is
 * met rather than dropped.  Allowed out of MINTING as well: an executor racing
 * the adoption finds the state moved on and its own exit no longer matches, so
 * its outcome changes nothing.  A divergence-start event recorded during that
 * mint re-arms here, which is right -- the adoption confirms the generation
 * being minted, not the later event.
 */
bool drbd_gen_obligation_discharge_by_adoption(struct drbd_device *device)
{
	return drbd_gen_obligation_transition(device,
					      GEN_OBL_IN(GEN_OBL_ARMED) |
					      GEN_OBL_IN(GEN_OBL_MINTING),
					      GEN_OBL_DISCHARGED, 0, 0);
}

/* Dispatch guard of the mint executor: only one caller enters MINTING, and
 * writes stay blocked while it runs.
 */
bool drbd_gen_obligation_mint_start(struct drbd_device *device)
{
	return drbd_gen_obligation_transition(device, GEN_OBL_IN(GEN_OBL_ARMED),
					      GEN_OBL_MINTING, 0, 0);
}

/* The single exit of the mint executor.  A new generation, or the proof that
 * none is owed, meets the obligation; anything else leaves it outstanding, so
 * that the next write, or a later trigger, tries again -- parked while writers
 * fail fast, see gen_obligation_retained_state().
 *
 * MINT_EXPOSED is the exception that does not move: the mint left the state at
 * UNCONFIRMED, where it stays until a peer confirms the generation.  Writes are
 * admitted meanwhile, with their completion held.
 */
void drbd_gen_obligation_mint_done(struct drbd_device *device, enum drbd_mint_outcome outcome)
{
	enum drbd_gen_obl_state to;

	if (!drbd_mint_still_owed(outcome))
		to = GEN_OBL_DISCHARGED;
	else
		to = gen_obligation_retained_state(device);

	drbd_gen_obligation_transition(device, GEN_OBL_IN(GEN_OBL_MINTING), to, 0, 0);
}

/* True if the transfer log still holds a write of this volume towards a peer
 * that is about to be given up: one of only_nodes, or -- with no node named --
 * any peer whose connection is not established.  Lifting the last IO suspension
 * runs CANCEL_SUSPENDED_IO and then COMPLETION_RESUMED over exactly these
 * requests, so the test uses the guard of the CANCEL_SUSPENDED_IO arm itself
 * and cannot drift from what that walk finalizes.
 */
static bool writes_held_towards_lost_peers(struct drbd_device *device, u64 only_nodes)
{
	struct drbd_peer_device *peer_device;
	struct drbd_request *req;
	u64 lost_nodes = only_nodes;
	bool found = false;

	rcu_read_lock();
	if (!lost_nodes) {
		for_each_peer_device_rcu(peer_device, device) {
			if (peer_device->connection->cstate[NOW] < C_CONNECTED)
				lost_nodes |= NODE_MASK(peer_device->node_id);
		}
	}

	list_for_each_entry_rcu(req, &device->resource->transfer_log, tl_requests) {
		int node_id;

		if (req->device != device)
			continue;
		if (!(req->local_rq_state & RQ_WRITE))
			continue;
		for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
			unsigned long s;

			if (!(lost_nodes & NODE_MASK(node_id)))
				continue;
			s = req->net_rq_state[node_id];
			if (!(s & RQ_NET_MASK) || s & RQ_NET_DONE)
				continue;
			found = true;
			break;
		}
		if (found)
			break;
	}
	rcu_read_unlock();
	return found;
}

/* Called at a resume exit, before the state change that can lift the last IO
 * suspension.  If that state change leaves peers behind, it gives up the
 * writes still held towards them (CANCEL_SUSPENDED_IO) and then completes
 * them to the application (COMPLETION_RESUMED).  That is a
 * completion decision on behalf of a replica which never saw the data, so the
 * data generation labelling it must exist before those completions: with such
 * writes in the log, materialize the obligation and mint here, synchronously
 * and ungated -- the decision carries the authority the mint would otherwise
 * ask for.
 *
 * With none, the mint is opportunistic and goes to the worker.  Where the
 * caller cannot tell whether its state change is the one lifting the last
 * suspension, minting anyway is correct: those writes are stranded towards a
 * peer that is gone either way.
 */
void drbd_gen_obligation_mint_before_resume(struct drbd_device *device, u64 only_nodes)
{
	if (drbd_gen_obligation_state(device) != GEN_OBL_ARMED)
		return;

	if (writes_held_towards_lost_peers(device, only_nodes)) {
		drbd_gen_obligation_materialize(device);
		if (drbd_gen_obligation_mint_start(device)) {
			drbd_gen_obligation_mint_done(device,
					drbd_uuid_new_current(device, false));
			wake_up(&device->misc_wait);
		}
	} else if (drbd_gen_obligation_mint_start(device)) {
		drbd_device_post_work(device, MAKE_NEW_CUR_UUID);
	}
}

/* A D_CONSISTENT survivor owes a post-loss reconcile before regaining
 * D_UP_TO_DATE, gap-free across
 * NOTIFY_PEERS_LOST_PRIMARY -> RECONCILE_PENDING -> RECONCILIATION_RESYNC.
 * Upgrade-only: outdating (< D_CONSISTENT) stays allowed, so a survivor of an
 * unreachable primary still outdates via the lost-peer twopc.
 */
static bool reconcile_hold_active(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool rv = false;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (test_bit(NOTIFY_PEERS_LOST_PRIMARY, &peer_device->connection->flags) ||
		    test_bit(RECONCILE_PENDING, peer_device->flags) ||
		    test_bit(RECONCILIATION_RESYNC, peer_device->flags)) {
			rv = true;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

/* We need to stay consistent if we are neighbor of a diskless primary with
 * different UUID. This function should be used if the device was D_UP_TO_DATE
 * before.
 */
static bool may_return_to_up_to_date(struct drbd_device *device, enum which_state which)
{
	struct drbd_peer_device *peer_device;
	bool rv = true;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (peer_device->disk_state[which] == D_DISKLESS &&
		    peer_device->connection->peer_role[which] == R_PRIMARY &&
		    peer_device->current_uuid != drbd_current_uuid(device)) {
			rv = false;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

/* Losing a primary whose own disk was at best D_OUTDATED cannot leave this node
 * behind data that survives nowhere else -- such a primary holds no
 * authoritative copy of its own.  This node only owes a post-loss reconcile if
 * some *surviving* diskful peer might hold a write it missed.  If this node is
 * the sync source for every surviving diskful peer, it is the sole
 * authoritative copy and must stay D_UP_TO_DATE instead of dropping to
 * D_CONSISTENT to await a reconcile that no one owes it.
 */
static bool sole_authority_after_incapable_primary_loss(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool lost_incapable_primary = false;
	bool peer_might_be_ahead = false;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		struct drbd_connection *connection = peer_device->connection;

		if (connection->peer_role[OLD] == R_PRIMARY &&
		    connection->cstate[NEW] < C_CONNECTED) {
			if (peer_device->disk_state[OLD] <= D_OUTDATED)
				lost_incapable_primary = true;
			else
				peer_might_be_ahead = true;

		/* A surviving diskful peer that we are not syncing to could hold
		 * a write we are missing (an outdated/inconsistent peer cannot).
		 */
		} else if (peer_device->disk_state[NEW] >= D_CONSISTENT)
			peer_might_be_ahead = true;
	}
	rcu_read_unlock();

	return lost_incapable_primary && !peer_might_be_ahead;
}

/**
 * may_be_up_to_date()  -  check if transition from D_CONSISTENT to D_UP_TO_DATE is allowed
 * @device: DRBD device.
 * @which: OLD or NEW
 *
 * When fencing is enabled, it may only transition from D_CONSISTENT to D_UP_TO_DATE
 * when ether all peers are connected, or outdated.
 */
static bool may_be_up_to_date(struct drbd_device *device, enum which_state which)
{
	bool all_peers_outdated = true;
	int node_id;

	if (!may_return_to_up_to_date(device, which) || reconcile_hold_active(device))
		return false;

	rcu_read_lock();
	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_md *peer_md = &device->ldev->md.peers[node_id];
		struct drbd_peer_device *peer_device;
		enum drbd_disk_state peer_disk_state;
		bool want_bitmap = true;

		if (node_id == device->ldev->md.node_id)
			continue;

		if (!test_bit(__MDF_HAVE_BITMAP, &peer_md->flags) &&
		    !test_bit(__MDF_NODE_EXISTS, &peer_md->flags))
			continue;

		if (!test_bit(__MDF_PEER_FENCING, &peer_md->flags))
			continue;
		peer_device = peer_device_by_node_id(device, node_id);
		if (peer_device) {
			struct drbd_peer_device_conf *pdc = rcu_dereference(peer_device->conf);

			want_bitmap = pdc->bitmap;
			peer_disk_state = peer_device->disk_state[NEW];
		} else {
			peer_disk_state = D_UNKNOWN;
		}

		switch (peer_disk_state) {
		case D_DISKLESS:
			if (!test_bit(__MDF_PEER_DEVICE_SEEN, &peer_md->flags))
				continue;
			fallthrough;
		case D_ATTACHING:
		case D_DETACHING:
		case D_FAILED:
		case D_NEGOTIATING:
		case D_UNKNOWN:
			if (!want_bitmap)
				continue;
			if (test_bit(__MDF_PEER_OUTDATED, &peer_md->flags))
				continue;
			break;
		case D_INCONSISTENT:
		case D_OUTDATED:
			continue;
		case D_CONSISTENT:
		case D_UP_TO_DATE:
			/* These states imply that there is a connection. If there is
			   a connection we do not need to insist that the peer was
			   outdated. */
			continue;
		case D_MASK:
			break;
		}

		all_peers_outdated = false;
	}
	rcu_read_unlock();
	return all_peers_outdated;
}

static bool stable_up_to_date_neighbor(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool rv = false;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (peer_device->disk_state[NEW] == D_UP_TO_DATE &&
		    peer_device->uuid_flags & UUID_FLAG_STABLE && /* primary is also stable */
		    peer_device->current_uuid == drbd_current_uuid(device)) {
			rv = true;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

/**
 * disk_state_from_md()  -  determine initial disk state
 * @device: DRBD device.
 *
 * When a disk is attached to a device, we set the disk state to D_NEGOTIATING.
 * We then wait for all connected peers to send the peer disk state.  Once that
 * has happened, we can determine the actual disk state based on the peer disk
 * states and the state of the disk itself.
 *
 * The initial disk state becomes D_UP_TO_DATE without fencing or when we know
 * that all peers have been outdated, and D_CONSISTENT otherwise.
 *
 * The caller either needs to have a get_ldev() reference, or need to call
 * this function only if disk_state[NOW] >= D_NEGOTIATING and holding the
 * state_rwlock.
 */
enum drbd_disk_state disk_state_from_md(struct drbd_device *device)
{
	enum drbd_disk_state disk_state;

	if (!drbd_md_test_flag(device->ldev, MDF_CONSISTENT))
		disk_state = D_INCONSISTENT;
	else if (!drbd_md_test_flag(device->ldev, MDF_WAS_UP_TO_DATE))
		disk_state = D_OUTDATED;
	else
		disk_state = may_be_up_to_date(device, NOW) ? D_UP_TO_DATE : D_CONSISTENT;

	return disk_state;
}

bool is_suspended_fen(struct drbd_resource *resource, enum which_state which)
{
	struct drbd_connection *connection;
	bool rv = false;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (connection->susp_fen[which]) {
			rv = true;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

bool resource_is_suspended(struct drbd_resource *resource, enum which_state which)
{
	bool rv = resource->susp_user[which] || resource->susp_nod[which] ||
		resource->susp_quorum[which] ||	resource->susp_uuid[which];

	if (rv)
		return rv;

	return is_suspended_fen(resource, which);
}

static void count_objects(struct drbd_resource *resource,
			  struct drbd_state_change_object_count *ocnt)
{
	struct drbd_path *path;
	struct drbd_device *device;
	struct drbd_connection *connection;
	int vnr;

	lockdep_assert_held(&resource->state_rwlock);

	ocnt->n_devices = 0;
	ocnt->n_connections = 0;
	ocnt->n_paths = 0;

	idr_for_each_entry(&resource->devices, device, vnr)
		ocnt->n_devices++;
	for_each_connection(connection, resource) {
		ocnt->n_connections++;
		list_for_each_entry(path, &connection->transport.paths, list) {
			ocnt->n_paths++;
		}
	}
}

static struct drbd_state_change *alloc_state_change(struct drbd_state_change_object_count *ocnt, gfp_t flags)
{
	struct drbd_state_change *state_change;
	unsigned int size;

	size = sizeof(struct drbd_state_change) +
	       ocnt->n_devices * sizeof(struct drbd_device_state_change) +
	       ocnt->n_connections * sizeof(struct drbd_connection_state_change) +
	       ocnt->n_devices * ocnt->n_connections * sizeof(struct drbd_peer_device_state_change) +
	       ocnt->n_paths * sizeof(struct drbd_path_state);
	state_change = kzalloc(size, flags);
	if (!state_change)
		return NULL;
	state_change->n_connections = ocnt->n_connections;
	state_change->n_devices = ocnt->n_devices;
	state_change->n_paths = ocnt->n_paths;
	state_change->devices = (void *)(state_change + 1);
	state_change->connections = (void *)&state_change->devices[ocnt->n_devices];
	state_change->peer_devices = (void *)&state_change->connections[ocnt->n_connections];
	state_change->paths = (void *)&state_change->peer_devices[ocnt->n_devices*ocnt->n_connections];
	return state_change;
}

struct drbd_state_change *remember_state_change(struct drbd_resource *resource, gfp_t gfp)
{
	struct drbd_state_change *state_change;
	struct drbd_device *device;
	struct drbd_connection *connection;
	struct drbd_state_change_object_count ocnt;
	int vnr;

	struct drbd_device_state_change *device_state_change;
	struct drbd_peer_device_state_change *peer_device_state_change;
	struct drbd_connection_state_change *connection_state_change;
	struct drbd_path_state *path_state; /* yes, not a _change :-( */

	lockdep_assert_held(&resource->state_rwlock);

	count_objects(resource, &ocnt);
	state_change = alloc_state_change(&ocnt, gfp);
	if (!state_change)
		return NULL;

	kref_get(&resource->kref);
	kref_debug_get(&resource->kref_debug, 5);
	state_change->resource->resource = resource;
	memcpy(state_change->resource->role,
	       resource->role, sizeof(resource->role));
	memcpy(state_change->resource->susp,
	       resource->susp_user, sizeof(resource->susp_user));
	memcpy(state_change->resource->susp_nod,
	       resource->susp_nod, sizeof(resource->susp_nod));
	memcpy(state_change->resource->susp_uuid,
	       resource->susp_uuid, sizeof(resource->susp_uuid));
	memcpy(state_change->resource->fail_io,
	       resource->fail_io, sizeof(resource->fail_io));
	memcpy(state_change->resource->resume_held_for_outdate,
	       resource->resume_held_for_outdate,
	       sizeof(resource->resume_held_for_outdate));

	device_state_change = state_change->devices;
	peer_device_state_change = state_change->peer_devices;
	idr_for_each_entry(&resource->devices, device, vnr) {
		struct drbd_peer_device *peer_device;

		kref_get(&device->kref);
		kref_debug_get(&device->kref_debug, 2);
		device_state_change->device = device;
		memcpy(device_state_change->disk_state,
		       device->disk_state, sizeof(device->disk_state));
		memcpy(device_state_change->have_quorum,
		       device->have_quorum, sizeof(device->have_quorum));

		/* The peer_devices for each device have to be enumerated in
		   the order of the connections. We may not use for_each_peer_device() here. */
		for_each_connection(connection, resource) {
			peer_device = conn_peer_device(connection, device->vnr);

			peer_device_state_change->peer_device = peer_device;
			memcpy(peer_device_state_change->disk_state,
			       peer_device->disk_state, sizeof(peer_device->disk_state));
			memcpy(peer_device_state_change->repl_state,
			       peer_device->repl_state, sizeof(peer_device->repl_state));
			memcpy(peer_device_state_change->resync_susp_user,
			       peer_device->resync_susp_user,
			       sizeof(peer_device->resync_susp_user));
			memcpy(peer_device_state_change->resync_susp_peer,
			       peer_device->resync_susp_peer,
			       sizeof(peer_device->resync_susp_peer));
			memcpy(peer_device_state_change->resync_susp_dependency,
			       peer_device->resync_susp_dependency,
			       sizeof(peer_device->resync_susp_dependency));
			memcpy(peer_device_state_change->resync_susp_other_c,
			       peer_device->resync_susp_other_c,
			       sizeof(peer_device->resync_susp_other_c));
			memcpy(peer_device_state_change->resync_susp_max_parallel,
			       peer_device->resync_susp_max_parallel,
			       sizeof(peer_device->resync_susp_max_parallel));
			memcpy(peer_device_state_change->resync_active,
			       peer_device->resync_active,
			       sizeof(peer_device->resync_active));
			memcpy(peer_device_state_change->replication,
			       peer_device->replication,
			       sizeof(peer_device->replication));
			memcpy(peer_device_state_change->peer_replication,
			       peer_device->peer_replication,
			       sizeof(peer_device->peer_replication));
			peer_device_state_change++;
		}
		device_state_change++;
	}

	connection_state_change = state_change->connections;
	path_state = state_change->paths;
	for_each_connection(connection, resource) {
		struct drbd_path *path;

		kref_get(&connection->kref);
		kref_debug_get(&connection->kref_debug, 7);
		connection_state_change->connection = connection;
		memcpy(connection_state_change->cstate,
		       connection->cstate, sizeof(connection->cstate));
		memcpy(connection_state_change->peer_role,
		       connection->peer_role, sizeof(connection->peer_role));
		memcpy(connection_state_change->susp_fen,
		       connection->susp_fen, sizeof(connection->susp_fen));

		list_for_each_entry(path, &connection->transport.paths, list) {
			/* Share the connection kref with above.
			 * Could also share the pointer, but would then need to
			 * remember an additional n_paths per connection
			 * count/offset (connection_state_change->n_paths++)
			 * to be able to associate the paths with its connection.
			 * So why not directly store the pointer here again. */
			path_state->connection = connection;
			kref_get(&path->kref);
			path_state->path = path;
			path_state->path_established = test_bit(TR_ESTABLISHED, &path->flags);

			path_state++;
		}

		connection_state_change++;
	}

	return state_change;
}

void copy_old_to_new_state_change(struct drbd_state_change *state_change)
{
	struct drbd_resource_state_change *resource_state_change = &state_change->resource[0];
	unsigned int n_device, n_connection, n_peer_device, n_peer_devices;

#define OLD_TO_NEW(x) \
	(x[NEW] = x[OLD])

	OLD_TO_NEW(resource_state_change->role);
	OLD_TO_NEW(resource_state_change->susp);
	OLD_TO_NEW(resource_state_change->susp_nod);
	OLD_TO_NEW(resource_state_change->susp_uuid);
	OLD_TO_NEW(resource_state_change->fail_io);
	OLD_TO_NEW(resource_state_change->resume_held_for_outdate);

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_connection_state_change *connection_state_change =
				&state_change->connections[n_connection];

		OLD_TO_NEW(connection_state_change->peer_role);
		OLD_TO_NEW(connection_state_change->cstate);
		OLD_TO_NEW(connection_state_change->susp_fen);
	}

	for (n_device = 0; n_device < state_change->n_devices; n_device++) {
		struct drbd_device_state_change *device_state_change =
			&state_change->devices[n_device];

		OLD_TO_NEW(device_state_change->disk_state);
		OLD_TO_NEW(device_state_change->have_quorum);
	}

	n_peer_devices = state_change->n_devices * state_change->n_connections;
	for (n_peer_device = 0; n_peer_device < n_peer_devices; n_peer_device++) {
		struct drbd_peer_device_state_change *p =
			&state_change->peer_devices[n_peer_device];

		OLD_TO_NEW(p->disk_state);
		OLD_TO_NEW(p->repl_state);
		OLD_TO_NEW(p->resync_susp_user);
		OLD_TO_NEW(p->resync_susp_peer);
		OLD_TO_NEW(p->resync_susp_dependency);
		OLD_TO_NEW(p->resync_susp_other_c);
		OLD_TO_NEW(p->resync_susp_max_parallel);
		OLD_TO_NEW(p->resync_active);
		OLD_TO_NEW(p->replication);
		OLD_TO_NEW(p->peer_replication);
	}

#undef OLD_TO_NEW
}

void forget_state_change(struct drbd_state_change *state_change)
{
	unsigned int n;

	if (!state_change)
		return;

	if (state_change->resource->resource) {
		kref_debug_put(&state_change->resource->resource->kref_debug, 5);
		kref_put(&state_change->resource->resource->kref, drbd_destroy_resource);
	}
	for (n = 0; n < state_change->n_devices; n++) {
		struct drbd_device *device = state_change->devices[n].device;

		if (device) {
			kref_debug_put(&device->kref_debug, 2);
			kref_put(&device->kref, drbd_destroy_device);
		}
	}
	for (n = 0; n < state_change->n_connections; n++) {
		struct drbd_connection *connection =
			state_change->connections[n].connection;

		if (connection) {
			kref_debug_put(&connection->kref_debug, 7);
			kref_put(&connection->kref, drbd_destroy_connection);
		}
	}
	for (n = 0; n < state_change->n_paths; n++) {
		struct drbd_path *path = state_change->paths[n].path;

		if (path)
			kref_put(&path->kref, drbd_destroy_path);
	}
	kfree(state_change);
}

static bool state_has_changed(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	struct drbd_device *device;
	int vnr;

	if (resource->state_change_flags & CS_FORCE_RECALC)
		return true;

	if (resource->role[OLD] != resource->role[NEW] ||
	    resource->susp_user[OLD] != resource->susp_user[NEW] ||
	    resource->susp_nod[OLD] != resource->susp_nod[NEW] ||
	    resource->susp_quorum[OLD] != resource->susp_quorum[NEW] ||
	    resource->susp_uuid[OLD] != resource->susp_uuid[NEW] ||
	    resource->fail_io[OLD] != resource->fail_io[NEW])
		return true;

	for_each_connection(connection, resource) {
		if (connection->cstate[OLD] != connection->cstate[NEW] ||
		    connection->peer_role[OLD] != connection->peer_role[NEW] ||
		    connection->susp_fen[OLD] != connection->susp_fen[NEW])
			return true;
	}

	idr_for_each_entry(&resource->devices, device, vnr) {
		struct drbd_peer_device *peer_device;

		if (device->disk_state[OLD] != device->disk_state[NEW] ||
		    device->have_quorum[OLD] != device->have_quorum[NEW])
			return true;

		for_each_peer_device(peer_device, device) {
			if (peer_device->disk_state[OLD] != peer_device->disk_state[NEW] ||
			    peer_device->repl_state[OLD] != peer_device->repl_state[NEW] ||
			    peer_device->resync_susp_user[OLD] !=
				peer_device->resync_susp_user[NEW] ||
			    peer_device->resync_susp_peer[OLD] !=
				peer_device->resync_susp_peer[NEW] ||
			    peer_device->resync_susp_dependency[OLD] !=
				peer_device->resync_susp_dependency[NEW] ||
			    peer_device->resync_susp_other_c[OLD] !=
				peer_device->resync_susp_other_c[NEW] ||
			    peer_device->resync_susp_max_parallel[OLD] !=
				peer_device->resync_susp_max_parallel[NEW] ||
			    peer_device->resync_active[OLD] !=
				peer_device->resync_active[NEW] ||
			    peer_device->replication[OLD] !=
				peer_device->replication[NEW] ||
			    peer_device->peer_replication[OLD] !=
				peer_device->peer_replication[NEW] ||
			    peer_device->uuid_flags & UUID_FLAG_GOT_STABLE)
				return true;
		}
	}
	return false;
}

static void ___begin_state_change(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	struct drbd_device *device;
	int vnr;

	resource->role[NEW] = resource->role[NOW];
	resource->susp_user[NEW] = resource->susp_user[NOW];
	resource->susp_nod[NEW] = resource->susp_nod[NOW];
	resource->susp_quorum[NEW] = resource->susp_quorum[NOW];
	resource->susp_uuid[NEW] = resource->susp_uuid[NOW];
	resource->fail_io[NEW] = resource->fail_io[NOW];
	resource->resume_held_for_outdate[NEW] = resource->resume_held_for_outdate[NOW];

	for_each_connection_rcu(connection, resource) {
		connection->cstate[NEW] = connection->cstate[NOW];
		connection->peer_role[NEW] = connection->peer_role[NOW];
		connection->susp_fen[NEW] = connection->susp_fen[NOW];
	}

	idr_for_each_entry(&resource->devices, device, vnr) {
		struct drbd_peer_device *peer_device;

		device->disk_state[NEW] = device->disk_state[NOW];
		device->have_quorum[NEW] = device->have_quorum[NOW];
		device->quorum[NEW] = device->quorum[NOW];

		for_each_peer_device_rcu(peer_device, device) {
			peer_device->disk_state[NEW] = peer_device->disk_state[NOW];
			peer_device->repl_state[NEW] = peer_device->repl_state[NOW];
			peer_device->resync_susp_user[NEW] =
				peer_device->resync_susp_user[NOW];
			peer_device->resync_susp_peer[NEW] =
				peer_device->resync_susp_peer[NOW];
			peer_device->resync_susp_dependency[NEW] =
				peer_device->resync_susp_dependency[NOW];
			peer_device->resync_susp_other_c[NEW] =
				peer_device->resync_susp_other_c[NOW];
			peer_device->resync_susp_max_parallel[NEW] =
				peer_device->resync_susp_max_parallel[NOW];
			peer_device->resync_active[NEW] =
				peer_device->resync_active[NOW];
			peer_device->replication[NEW] =
				peer_device->replication[NOW];
			peer_device->peer_replication[NEW] =
				peer_device->peer_replication[NOW];
		}
	}
}

static void __begin_state_change(struct drbd_resource *resource)
{
	rcu_read_lock();
	___begin_state_change(resource);
}

static enum drbd_state_rv try_state_change(struct drbd_resource *resource)
{
	enum drbd_state_rv rv;

	if (!state_has_changed(resource))
		return SS_NOTHING_TO_DO;
	sanitize_state(resource);
	rv = is_valid_transition(resource);
	if (rv >= SS_SUCCESS && !(resource->state_change_flags & CS_HARD))
		rv = is_valid_soft_transition(resource);
	return rv;
}

static void apply_update_to_exposed_data_uuid(struct drbd_resource *resource)
{
	struct drbd_device *device;
	int vnr;

	idr_for_each_entry(&resource->devices, device, vnr) {
		u64 nedu = device->next_exposed_data_uuid;
		int changed = 0;

		if (!nedu)
			continue;
		if (device->disk_state[NOW] < D_INCONSISTENT)
			changed = drbd_uuid_set_exposed(device, nedu, false);

		device->next_exposed_data_uuid = 0;
		if (changed)
			drbd_info(device, "Executing delayed exposed data uuid update: %016llX\n",
				  (unsigned long long)device->exposed_data_uuid);
		else
			drbd_info(device, "Canceling delayed exposed data uuid update\n");
	}
}

/* Discard the replies along with the transaction they answered, so the next
 * one cannot read a reply to this one as its own.
 */
static void drbd_clear_twopc_replies(struct drbd_resource *resource)
{
	struct drbd_connection *connection;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		clear_bit(TWOPC_PREPARED, &connection->flags);
		clear_bit(TWOPC_YES, &connection->flags);
		clear_bit(TWOPC_NO, &connection->flags);
		clear_bit(TWOPC_RETRY, &connection->flags);
	}
	rcu_read_unlock();
}

/* A participant of a resize keeps its application I/O suspended until the
 * transaction ends here, so that no write is in flight on any link when the
 * COMMIT arrives and every node writes its bitmap in parallel. A participant
 * takes it in the state_rwlock section that makes it one, the initiator once
 * it knows that it commits; either way under the lock that orders it against
 * the end of the transaction.
 */
void twopc_suspend_io(struct drbd_device *device)
{
	lockdep_assert_held(&device->resource->state_rwlock);

	if (!test_and_set_bit(TWOPC_IO_SUSPENDED, &device->flags))
		__drbd_suspend_io(device);
}

/* The peers' 2PC timers start when they receive the prepare. The initiator's
 * drain before the COMMIT adds to a peer's drain before its reply, and
 * forwarded prepares chain the drains, so their sum has to stay well below
 * the 2PC timeout. A drain that does not finish in time falls back to
 * serialized bitmap writes; a 2PC timeout on a peer would leave the cluster
 * with diverging sizes.
 */
static long twopc_drain_timeout(struct drbd_resource *resource)
{
	return twopc_timeout(resource) / 8;
}

void twopc_drain_io(struct drbd_device *device, enum suspend_scope ss)
{
	long timeout = twopc_drain_timeout(device->resource);

	if (!drbd_wait_io_drained(device, ss, timeout))
		drbd_info(device, "Application I/O did not drain within %ums, continuing size change\n",
			  jiffies_to_msecs(timeout));
}

void __clear_remote_state_change(struct drbd_resource *resource)
{
	bool is_connect = resource->twopc_reply.is_connect;
	int initiator_node_id = resource->twopc_reply.initiator_node_id;
	struct drbd_connection *connection, *connect_connection = NULL;
	struct drbd_device *device;
	int vnr;

	lockdep_assert_held(&resource->state_rwlock);

	if (is_connect) {
		rcu_read_lock();
		for_each_connection_rcu(connection, resource) {
			if (drbd_twopc_between_peer_and_me(connection))
				connect_connection = connection;
		}
		rcu_read_unlock();
	}
	spin_lock(&resource->initiator_flush_lock);
	resource->flush_connect_nodes = 0;
	spin_unlock(&resource->initiator_flush_lock);

	idr_for_each_entry(&resource->devices, device, vnr) {
		if (test_and_clear_bit(TWOPC_IO_SUSPENDED, &device->flags))
			drbd_resume_io(device);
	}

	resource->remote_state_change = false;
	resource->twopc_reply.initiator_node_id = -1;
	resource->twopc_reply.tid = 0;
	/* A reply this transaction scheduled but did not get to send answers a
	 * tid that no longer exists.  Leaving the flag set also blocks
	 * when_done_lock() until the work runs.
	 */
	clear_bit(TWOPC_WORK_PENDING, &resource->flags);
	clear_bit(TWOPC_PREPARING, &resource->flags);
	drbd_clear_twopc_replies(resource);

	if (is_connect && resource->twopc_prepare_reply_cmd == 0) {
		rcu_read_lock();
		connection = drbd_connection_by_node_id(resource, initiator_node_id);
		if (connection)
			abort_connect(connection);
		rcu_read_unlock();
	}

	/* A connect that did not happen: answer what we held back for it */
	if (connect_connection && connect_connection->cstate[NOW] != C_CONNECTED)
		drbd_flush_ack_for_lost_peer(connect_connection);

	wake_up_all(&resource->twopc_wait);

	/* Do things that where postponed to after two-phase commits finished */
	apply_update_to_exposed_data_uuid(resource);
}

static bool state_is_stable(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool stable = true;

	/* DO NOT add a default clause, we want the compiler to warn us
	 * for any newly introduced state we may have forgotten to add here */

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		switch (peer_device->repl_state[NOW]) {
		/* New io is only accepted when the peer device is unknown or there is
		 * a well-established connection. */
		case L_OFF:
		case L_ESTABLISHED:
		case L_SYNC_SOURCE:
		case L_SYNC_TARGET:
		case L_VERIFY_S:
		case L_VERIFY_T:
		case L_PAUSED_SYNC_S:
		case L_PAUSED_SYNC_T:
		case L_AHEAD:
		case L_BEHIND:
		case L_STARTING_SYNC_S:
		case L_STARTING_SYNC_T:
			break;

			/* Allow IO in BM exchange states with new protocols */
		case L_WF_BITMAP_S:
			if (peer_device->connection->agreed_pro_version < 96)
				stable = false;
			break;

			/* no new io accepted in these states */
		case L_WF_BITMAP_T:
		case L_WF_SYNC_UUID:
			stable = false;
			break;
		}
		if (!stable)
			break;
	}
	rcu_read_unlock();

	switch (device->disk_state[NOW]) {
	case D_DISKLESS:
	case D_INCONSISTENT:
	case D_OUTDATED:
	case D_CONSISTENT:
	case D_UP_TO_DATE:
	case D_FAILED:
	case D_DETACHING:
		/* disk state is stable as well. */
		break;

	/* no new io accepted during transitional states */
	case D_ATTACHING:
	case D_NEGOTIATING:
	case D_UNKNOWN:
	case D_MASK:
		stable = false;
	}

	return stable;
}

static bool drbd_state_change_is_connect(struct drbd_resource *resource)
{
	struct drbd_connection *connection;

	for_each_connection(connection, resource) {
		if (connection->cstate[NOW] == C_CONNECTING &&
				connection->cstate[NEW] == C_CONNECTED)
			return true;
	}

	return false;
}

static struct after_state_change_work *alloc_after_state_change_work(struct drbd_resource *resource)
{
	struct after_state_change_work *work;

	lockdep_assert_held(&resource->state_rwlock);

	/* If the resource is already "unregistered", the worker thread
	 * is gone, there is no-one to consume the work item and release
	 * the associated refcounts. Just don't even create it.
	 */
	if (test_bit(R_UNREGISTERED, &resource->flags))
		return NULL;

	work = kmalloc_obj(*work, GFP_ATOMIC);
	if (work) {
		work->state_change = remember_state_change(resource, GFP_ATOMIC);
		if (!work->state_change) {
			kfree(work);
			work = NULL;
		}
	}
	if (!work)
		drbd_err(resource, "Could not allocate after state change work\n");

	return work;
}

static void queue_after_state_change_work(struct drbd_resource *resource,
					  struct completion *done,
					  struct after_state_change_work *work)
{
	if (work) {
		work->w.cb = w_after_state_change;
		work->done = done;
		drbd_queue_work(&resource->work, &work->w);
	} else if (done) {
		complete(done);
	}
}

static enum drbd_state_rv ___end_state_change(struct drbd_resource *resource, struct completion *done,
					      enum drbd_state_rv rv, const char *tag)
{
	enum chg_state_flags flags = resource->state_change_flags;
	struct drbd_connection *connection;
	struct drbd_device *device;
	bool is_connect;
	unsigned int pro_ver;
	int vnr;
	bool all_devs_have_quorum = true;
	struct after_state_change_work *work;
	unsigned int fsc;

	if (flags & CS_ABORT)
		goto out;
	if (rv >= SS_SUCCESS)
		rv = try_state_change(resource);
	if (rv < SS_SUCCESS) {
		if (flags & CS_VERBOSE) {
			drbd_err(resource, "State change failed: %s (%d)\n",
					drbd_set_st_err_str(rv), rv);
			print_state_change(resource, "Failed: ", tag);
		}
		goto out;
	}
	if (flags & CS_PREPARE)
		goto out;

	update_members(resource);
	fsc = finish_state_change(resource, tag);

	/* Check whether we are establishing a connection before applying the change. */
	is_connect = drbd_state_change_is_connect(resource);

	/* This remembers the state change, so call before applying the change. */
	work = alloc_after_state_change_work(resource);

	/* changes to local_cnt and device flags should be visible before
	 * changes to state, which again should be visible before anything else
	 * depending on that change happens. */
	smp_wmb();
	resource->role[NOW] = resource->role[NEW];
	resource->susp_user[NOW] = resource->susp_user[NEW];
	resource->susp_nod[NOW] = resource->susp_nod[NEW];
	resource->susp_quorum[NOW] = resource->susp_quorum[NEW];
	resource->susp_uuid[NOW] = resource->susp_uuid[NEW];
	resource->fail_io[NOW] = resource->fail_io[NEW];
	resource->resume_held_for_outdate[NOW] = resource->resume_held_for_outdate[NEW];
	resource->cached_susp = resource_is_suspended(resource, NEW);

	pro_ver = PRO_VERSION_MAX;
	for_each_connection(connection, resource) {
		bool was_down = connection->cstate[NOW] < C_CONNECTED;

		connection->cstate[NOW] = connection->cstate[NEW];
		connection->peer_role[NOW] = connection->peer_role[NEW];
		connection->susp_fen[NOW] = connection->susp_fen[NEW];

		pro_ver = min_t(unsigned int, pro_ver,
			connection->agreed_pro_version);

		wake_up(&connection->ee_wait);

		/* Wake the sender here and not in finish_state_change(): only
		 * now does it read a cstate that lets it pick up the transfer
		 * log again.
		 */
		if (was_down && connection->cstate[NOW] == C_CONNECTED)
			wake_up(&connection->sender_work.q_wait);
	}
	resource->cached_min_aggreed_protocol_version = pro_ver;

	idr_for_each_entry(&resource->devices, device, vnr) {
		bool err_io_before = device->cached_err_io;
		struct drbd_res_opts *o = &resource->res_opts;
		struct drbd_peer_device *peer_device;
		bool err_io;

		device->disk_state[NOW] = device->disk_state[NEW];
		device->have_quorum[NOW] = device->have_quorum[NEW];
		device->quorum[NOW] = device->quorum[NEW];

		if (!device->have_quorum[NOW])
			all_devs_have_quorum = false;

		for_each_peer_device(peer_device, device) {
			peer_device->disk_state[NOW] = peer_device->disk_state[NEW];
			peer_device->repl_state[NOW] = peer_device->repl_state[NEW];
			peer_device->resync_susp_user[NOW] =
				peer_device->resync_susp_user[NEW];
			peer_device->resync_susp_peer[NOW] =
				peer_device->resync_susp_peer[NEW];
			peer_device->resync_susp_dependency[NOW] =
				peer_device->resync_susp_dependency[NEW];
			peer_device->resync_susp_other_c[NOW] =
				peer_device->resync_susp_other_c[NEW];
			peer_device->resync_susp_max_parallel[NOW] =
				peer_device->resync_susp_max_parallel[NEW];
			peer_device->resync_active[NOW] =
				peer_device->resync_active[NEW];
			peer_device->replication[NOW] =
				peer_device->replication[NEW];
			peer_device->peer_replication[NOW] =
				peer_device->peer_replication[NEW];
		}
		device->cached_state_unstable = !state_is_stable(device);
		err_io = (o->on_no_quorum == ONQ_IO_ERROR && !device->have_quorum[NOW]) ||
			(o->on_no_data == OND_IO_ERROR && !drbd_data_accessible(device, NOW)) ||
			resource->fail_io[NEW];

		/* Park and unpark the obligation at the edges of the io-error
		 * policy, so that whichever of the two holds writes back covers
		 * the moment the other changes: unpark before write admission
		 * returns, park once the errors already fail every write.
		 */
		if (err_io_before && !err_io)
			gen_obligation_unpark(device);
		device->cached_err_io = err_io;
		if (err_io && !err_io_before)
			gen_obligation_park(device);
	}
	resource->cached_all_devices_have_quorum = all_devs_have_quorum;
	smp_wmb(); /* Make the new state visible before the wake-ups below! */

	/* Release held completions only now: drbd_req_complete() fails them
	 * by cached_err_io, which must be that of the new state.
	 */
	if (fsc & FSC_RESUME_WALK)
		__tl_walk(resource, NULL, NULL, COMPLETION_RESUMED);
	if (fsc & FSC_RESTART_SUSPENDED)
		drbd_restart_suspended_reqs(resource);

	idr_for_each_entry(&resource->devices, device, vnr) {
		struct drbd_peer_device *peer_device;

		ensure_exposed_data_uuid(device);

		wake_up(&device->al_wait);
		wake_up(&device->misc_wait);

		/* Due to the exclusivity of two-phase commits, there can only
		 * be one connection being established at once. Hence it is OK
		 * to release uuid_sem for all connections if the state change
		 * is establishing any connection. */
		if (is_connect) {
			for_each_peer_device(peer_device, device) {
				if (test_and_clear_bit(HOLDING_UUID_READ_LOCK, peer_device->flags))
					up_read_non_owner(&device->uuid_sem);
			}
		}
	}

	/* Progress for the bounded wait in stable_state_change(). The other
	 * wake-ups of state_wait are not state changes, and must not count.
	 */
	if (rv != SS_NOTHING_TO_DO)
		resource->state_change_seq++;
	wake_up_all(&resource->state_wait);

	/* Now that NOW carries this change, re-derive the outcome of a cluster-wide
	 * state change that is still waiting for replies: a prepared peer that just
	 * lost its connection cannot reply, so the wait ends in a retry instead of a
	 * twopc-timeout.  The wake_up_all() above reaches a transaction this node
	 * initiated; this reaches one it only forwards, whose reply goes upstream
	 * from twopc_work and has nobody sleeping on state_wait.  Not where
	 * this state change ends the transaction itself: the
	 * __clear_remote_state_change() below discards it and its replies.
	 */
	if (!(flags & CS_TWOPC))
		drbd_maybe_cluster_wide_reply(resource);

	/* Informed confirmation of a rotated data generation.  This state change
	 * may have gained quorum, brought a sync peer UpToDate, or lost a peer
	 * (discharging its durable-ack requirement) -- any of which can complete the
	 * "every surviving sync peer has it, and we are quorate" picture.  Release
	 * the held completions of any generation that just became confirmed.  Runs
	 * post-commit (NOW reflects the new state) under state_rwlock, like the
	 * COMPLETION_RESUMED walk above.
	 */
	{
		bool release_gen = false;

		idr_for_each_entry(&resource->devices, device, vnr)
			if (drbd_maybe_release_rotated_gen(device))
				release_gen = true;
		if (release_gen)
			__tl_walk(resource, NULL, NULL, NEW_UUID_CONFIRMED);
	}

	/* Call this after applying the state change from NEW to NOW. */
	queue_after_state_change_work(resource, done, work);
out:
	rcu_read_unlock();

	if ((flags & CS_TWOPC) && !(flags & CS_PREPARE))
		__clear_remote_state_change(resource);

	resource->state_change_err_str = NULL;
	return rv;
}

void state_change_lock(struct drbd_resource *resource, unsigned long *irq_flags, enum chg_state_flags flags)
{
	if ((flags & CS_SERIALIZE) && !(flags & (CS_ALREADY_SERIALIZED | CS_PREPARED))) {
		WARN_ONCE(current == resource->worker.task,
			"worker should not initiate state changes with CS_SERIALIZE\n");
		down(&resource->state_sem);
	}
	write_lock_irqsave(&resource->state_rwlock, *irq_flags);
	resource->state_change_flags = flags;
}

static void __state_change_unlock(struct drbd_resource *resource, unsigned long *irq_flags, struct completion *done)
{
	enum chg_state_flags flags = resource->state_change_flags;

	resource->state_change_flags = 0;
	write_unlock_irqrestore(&resource->state_rwlock, *irq_flags);
	if (done && expect(resource, current != resource->worker.task))
		wait_for_completion(done);
	if ((flags & CS_SERIALIZE) && !(flags & (CS_ALREADY_SERIALIZED | CS_PREPARE)))
		up(&resource->state_sem);
}

void state_change_unlock(struct drbd_resource *resource, unsigned long *irq_flags)
{
	__state_change_unlock(resource, irq_flags, NULL);
}

void begin_state_change_locked(struct drbd_resource *resource, enum chg_state_flags flags)
{
	BUG_ON(flags & (CS_SERIALIZE | CS_WAIT_COMPLETE | CS_PREPARE | CS_ABORT));
	resource->state_change_flags = flags;
	__begin_state_change(resource);
}

enum drbd_state_rv end_state_change_locked(struct drbd_resource *resource, const char *tag)
{
	return ___end_state_change(resource, NULL, SS_SUCCESS, tag);
}

void begin_state_change(struct drbd_resource *resource, unsigned long *irq_flags, enum chg_state_flags flags)
{
	state_change_lock(resource, irq_flags, flags);
	__begin_state_change(resource);
}

static enum drbd_state_rv __end_state_change(struct drbd_resource *resource,
					     unsigned long *irq_flags,
					     enum drbd_state_rv rv,
					     const char *tag)
{
	enum chg_state_flags flags = resource->state_change_flags;
	struct completion __done, *done = NULL;

	if ((flags & CS_WAIT_COMPLETE) && !(flags & (CS_PREPARE | CS_ABORT))) {
		done = &__done;
		init_completion(done);
	}
	rv = ___end_state_change(resource, done, rv, tag);
	__state_change_unlock(resource, irq_flags, rv >= SS_SUCCESS ? done : NULL);
	return rv;
}

enum drbd_state_rv end_state_change(struct drbd_resource *resource, unsigned long *irq_flags,
		const char *tag)
{
	return __end_state_change(resource, irq_flags, SS_SUCCESS, tag);
}

void abort_state_change(struct drbd_resource *resource, unsigned long *irq_flags)
{
	resource->state_change_flags &= ~CS_VERBOSE;
	__end_state_change(resource, irq_flags, SS_UNKNOWN_ERROR, NULL);
}

void abort_state_change_locked(struct drbd_resource *resource)
{
	resource->state_change_flags &= ~CS_VERBOSE;
	___end_state_change(resource, NULL, SS_UNKNOWN_ERROR, NULL);
}

static void begin_remote_state_change(struct drbd_resource *resource, unsigned long *irq_flags)
{
	rcu_read_unlock();
	write_unlock_irqrestore(&resource->state_rwlock, *irq_flags);
}

static void __end_remote_state_change(struct drbd_resource *resource, enum chg_state_flags flags)
{
	rcu_read_lock();
	resource->state_change_flags = flags;
	___begin_state_change(resource);
}

static void end_remote_state_change(struct drbd_resource *resource, unsigned long *irq_flags, enum chg_state_flags flags)
{
	write_lock_irqsave(&resource->state_rwlock, *irq_flags);
	__end_remote_state_change(resource, flags);
}

void clear_remote_state_change(struct drbd_resource *resource)
{
	unsigned long irq_flags;

	write_lock_irqsave(&resource->state_rwlock, irq_flags);
	__clear_remote_state_change(resource);
	write_unlock_irqrestore(&resource->state_rwlock, irq_flags);
}

static union drbd_state drbd_get_resource_state(struct drbd_resource *resource, enum which_state which)
{
	union drbd_state rv = { {
		.conn = C_STANDALONE,  /* really: undefined */
		/* (user_isp, peer_isp, and aftr_isp are undefined as well.) */
		.disk = D_UNKNOWN,  /* really: undefined */
		.role = resource->role[which],
		.peer = R_UNKNOWN,  /* really: undefined */
		.susp = resource->susp_user[which] || resource->susp_quorum[which] || resource->susp_uuid[which],
		.susp_nod = resource->susp_nod[which],
		.susp_fen = is_suspended_fen(resource, which),
		.pdsk = D_UNKNOWN,  /* really: undefined */
	} };

	return rv;
}

union drbd_state drbd_get_device_state(struct drbd_device *device, enum which_state which)
{
	union drbd_state rv = drbd_get_resource_state(device->resource, which);

	rv.disk = device->disk_state[which];
	rv.quorum = device->have_quorum[which];

	return rv;
}

union drbd_state drbd_get_peer_device_state(struct drbd_peer_device *peer_device, enum which_state which)
{
	struct drbd_connection *connection = peer_device->connection;
	union drbd_state rv;

	rv = drbd_get_device_state(peer_device->device, which);
	rv.user_isp = peer_device->resync_susp_user[which];
	rv.peer_isp = peer_device->resync_susp_peer[which];
	rv.aftr_isp = resync_susp_comb_dep(peer_device, which);
	rv.conn = combined_conn_state(peer_device, which);
	rv.peer = connection->peer_role[which];
	rv.pdsk = peer_device->disk_state[which];

	return rv;
}

enum drbd_disk_state conn_highest_disk(struct drbd_connection *connection)
{
	enum drbd_disk_state disk_state = D_DISKLESS;
	struct drbd_peer_device *peer_device;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		struct drbd_device *device = peer_device->device;

		disk_state = max_t(enum drbd_disk_state, disk_state, device->disk_state[NOW]);
	}
	rcu_read_unlock();

	return disk_state;
}

enum drbd_disk_state conn_highest_pdsk(struct drbd_connection *connection)
{
	enum drbd_disk_state disk_state = D_DISKLESS;
	struct drbd_peer_device *peer_device;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr)
		disk_state = max_t(enum drbd_disk_state, disk_state, peer_device->disk_state[NOW]);
	rcu_read_unlock();

	return disk_state;
}

static bool suspend_reason_changed(struct drbd_resource *resource)
{
	return resource->susp_user[OLD] != resource->susp_user[NEW] ||
		resource->susp_nod[OLD] != resource->susp_nod[NEW] ||
		resource->susp_quorum[OLD] != resource->susp_quorum[NEW] ||
		resource->susp_uuid[OLD] != resource->susp_uuid[NEW] ||
		is_suspended_fen(resource, OLD) != is_suspended_fen(resource, NEW);
}

static bool resync_suspended(struct drbd_peer_device *peer_device, enum which_state which)
{
	return peer_device->resync_susp_user[which] ||
	       peer_device->resync_susp_peer[which] ||
	       peer_device->resync_susp_max_parallel[which] ||
	       resync_susp_comb_dep(peer_device, which);
}

static int scnprintf_resync_suspend_flags(char *buffer, size_t size,
					  struct drbd_peer_device *peer_device,
					  enum which_state which)
{
	struct drbd_device *device = peer_device->device;
	char *b = buffer, *end = buffer + size;

	if (!resync_suspended(peer_device, which))
		return scnprintf(buffer, size, "no");

	if (peer_device->resync_susp_user[which])
		b += scnprintf(b, end - b, "user,");
	if (peer_device->resync_susp_peer[which])
		b += scnprintf(b, end - b, "peer,");
	if (peer_device->resync_susp_dependency[which])
		b += scnprintf(b, end - b, "after dependency,");
	if (peer_device->resync_susp_other_c[which])
		b += scnprintf(b, end - b, "connection dependency,");
	if (peer_device->resync_susp_max_parallel[which])
		b += scnprintf(b, end - b, "max-parallel,");
	if (is_sync_source_state(peer_device, which) && device->disk_state[which] <= D_INCONSISTENT)
		b += scnprintf(b, end - b, "disk inconsistent,");

	*(--b) = 0;

	return b - buffer;
}

int scnprintf_io_suspend_flags(char *buffer, size_t size,
			       struct drbd_resource *resource,
			       enum which_state which)
{
	char *b = buffer, *end = buffer + size;

	if (!resource_is_suspended(resource, which))
		return scnprintf(buffer, size, "no");

	if (resource->susp_user[which])
		b += scnprintf(b, end - b, "user,");
	if (resource->susp_nod[which])
		b += scnprintf(b, end - b, "no-disk,");
	if (is_suspended_fen(resource, which))
		b += scnprintf(b, end - b, "fencing,");
	if (resource->susp_quorum[which])
		b += scnprintf(b, end - b, "quorum,");
	if (resource->susp_uuid[which])
		b += scnprintf(b, end - b, "uuid,");
	*(--b) = 0;

	return b - buffer;
}

static void print_state_change(struct drbd_resource *resource, const char *prefix, const char *tag)
{
	char buffer[150], *b, *end = buffer + sizeof(buffer);
	struct drbd_connection *connection;
	struct drbd_device *device;
	enum drbd_role *role = resource->role;
	bool *fail_io = resource->fail_io;
	int vnr;

	b = buffer;
	if (role[OLD] != role[NEW])
		b += scnprintf(b, end - b, "role( %s -> %s ) ",
			       drbd_role_str(role[OLD]),
			       drbd_role_str(role[NEW]));
	if (suspend_reason_changed(resource)) {
		b += scnprintf(b, end - b, "susp-io( ");
		b += scnprintf_io_suspend_flags(b, end - b, resource, OLD);
		b += scnprintf(b, end - b, " -> ");
		b += scnprintf_io_suspend_flags(b, end - b, resource, NEW);
		b += scnprintf(b, end - b, " ) ");
	}
	if (fail_io[OLD] != fail_io[NEW])
		b += scnprintf(b, end - b, "force-io-failures( %s -> %s ) ",
			       fail_io[OLD] ? "yes" : "no",
			       fail_io[NEW] ? "yes" : "no");
	if (b != buffer) {
		*(b-1) = 0;
		drbd_info(resource, "%s%s%s%s%s\n", prefix, buffer,
			tag ? " [" : "", tag ?: "", tag ? "]" : "");
	}

	for_each_connection(connection, resource) {
		enum drbd_conn_state *cstate = connection->cstate;
		enum drbd_role *peer_role = connection->peer_role;

		b = buffer;
		if (cstate[OLD] != cstate[NEW])
			b += scnprintf(b, end - b, "conn( %s -> %s ) ",
				       drbd_conn_str(cstate[OLD]),
				       drbd_conn_str(cstate[NEW]));
		if (peer_role[OLD] != peer_role[NEW])
			b += scnprintf(b, end - b, "peer( %s -> %s ) ",
				       drbd_role_str(peer_role[OLD]),
				       drbd_role_str(peer_role[NEW]));

		if (b != buffer) {
			*(b-1) = 0;
			drbd_info(connection, "%s%s%s%s%s\n", prefix, buffer,
				tag ? " [" : "", tag ?: "", tag ? "]" : "");
		}
	}

	idr_for_each_entry(&resource->devices, device, vnr) {
		struct drbd_peer_device *peer_device;
		enum drbd_disk_state *disk_state = device->disk_state;
		bool *have_quorum = device->have_quorum;

		b = buffer;
		if (disk_state[OLD] != disk_state[NEW])
			b += scnprintf(b, end - b, "disk( %s -> %s ) ",
				       drbd_disk_str(disk_state[OLD]),
				       drbd_disk_str(disk_state[NEW]));
		if (have_quorum[OLD] != have_quorum[NEW])
			b += scnprintf(b, end - b, "quorum( %s -> %s ) ",
				       have_quorum[OLD] ? "yes" : "no",
				       have_quorum[NEW] ? "yes" : "no");
		if (b != buffer) {
			*(b-1) = 0;
			drbd_info(device, "%s%s%s%s%s\n", prefix, buffer,
				tag ? " [" : "", tag ?: "", tag ? "]" : "");
		}

		for_each_peer_device(peer_device, device) {
			enum drbd_disk_state *peer_disk_state = peer_device->disk_state;
			enum drbd_repl_state *repl_state = peer_device->repl_state;
			bool *replication = peer_device->replication;
			bool *peer_replication = peer_device->peer_replication;

			b = buffer;
			if (peer_disk_state[OLD] != peer_disk_state[NEW])
				b += scnprintf(b, end - b, "pdsk( %s -> %s ) ",
					       drbd_disk_str(peer_disk_state[OLD]),
					       drbd_disk_str(peer_disk_state[NEW]));
			if (repl_state[OLD] != repl_state[NEW])
				b += scnprintf(b, end - b, "repl( %s -> %s ) ",
					       drbd_repl_str(repl_state[OLD]),
					       drbd_repl_str(repl_state[NEW]));

			if (resync_suspended(peer_device, OLD) !=
			    resync_suspended(peer_device, NEW)) {
				b += scnprintf(b, end - b, "resync-susp( ");
				b += scnprintf_resync_suspend_flags(b, end - b, peer_device, OLD);
				b += scnprintf(b, end - b, " -> ");
				b += scnprintf_resync_suspend_flags(b, end - b, peer_device, NEW);
				b += scnprintf(b, end - b, " ) ");
			}

			if (replication[OLD] != replication[NEW])
				b += scnprintf(b, end - b, "replication( %s -> %s ) ",
					       replication[OLD] ? "yes" : "no",
					       replication[NEW] ? "yes" : "no");

			if (peer_replication[OLD] != peer_replication[NEW])
				b += scnprintf(b, end - b, "peer_replication( %s -> %s ) ",
					       peer_replication[OLD] ? "yes" : "no",
					       peer_replication[NEW] ? "yes" : "no");

			if (b != buffer) {
				*(b-1) = 0;
				drbd_info(peer_device, "%s%s%s%s%s\n", prefix, buffer,
					tag ? " [" : "", tag ?: "", tag ? "]" : "");
			}
		}
	}
}

static bool local_disk_may_be_outdated(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;

	if (device->resource->role[NEW] == R_PRIMARY) {
		for_each_peer_device(peer_device, device) {
			if (peer_device->disk_state[NEW] == D_UP_TO_DATE &&
			    peer_device->repl_state[NEW] == L_WF_BITMAP_T)
				return true;
		}
		return false;
	}

	for_each_peer_device(peer_device, device) {
		if (peer_device->connection->peer_role[NEW] == R_PRIMARY &&
		    peer_device->repl_state[NEW] > L_OFF)
			goto have_primary_neighbor;
	}

	return true;	/* No neighbor primary, I might be outdated*/

have_primary_neighbor:
	/* Allow self outdating while connecting to a diskless primary. */
	if (peer_device->disk_state[NEW] == D_DISKLESS &&
	    peer_device->repl_state[OLD] == L_OFF && peer_device->repl_state[NEW] == L_ESTABLISHED)
		return true;

	for_each_peer_device(peer_device, device) {
		enum drbd_repl_state repl_state = peer_device->repl_state[NEW];

		switch (repl_state) {
		case L_WF_BITMAP_S:
		case L_STARTING_SYNC_S:
		case L_SYNC_SOURCE:
		case L_PAUSED_SYNC_S:
		case L_AHEAD:
		case L_ESTABLISHED:
		case L_VERIFY_S:
		case L_VERIFY_T:
		case L_OFF:
			continue;
		case L_WF_SYNC_UUID:
		case L_WF_BITMAP_T:
		case L_STARTING_SYNC_T:
		case L_SYNC_TARGET:
		case L_PAUSED_SYNC_T:
		case L_BEHIND:
			return true;
		}
	}

	return false;
}

static int calc_quorum_at(s32 setting, int voters)
{
	int quorum_at;

	switch (setting) {
	case QOU_MAJORITY:
		quorum_at = voters / 2 + 1;
		break;
	case QOU_ALL:
		quorum_at = voters;
		break;
	default:
		quorum_at = setting;
	}

	return quorum_at;
}

static void __calc_quorum_with_disk(struct drbd_device *device, struct quorum_detail *qd)
{
	struct drbd_resource *resource = device->resource;
	const u64 quorumless_nodes = device->have_quorum[NOW] ? ~resource->members : 0;
	const int my_node_id = resource->res_opts.node_id;
	int node_id;

	check_wrongly_set_mdf_exists(device);

	rcu_read_lock();
	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_md *peer_md = &device->ldev->md.peers[node_id];
		struct drbd_peer_device *peer_device;
		enum drbd_disk_state disk_state;
		enum drbd_repl_state repl_state;
		bool is_intentional_diskless, is_tiebreaker;
		struct drbd_net_conf *nc;

		if (node_id == my_node_id) {
			disk_state = device->disk_state[NEW];
			if (disk_state > D_DISKLESS) {
				if (disk_state == D_UP_TO_DATE)
					qd->up_to_date++;
				else
					qd->present++;
			}
			continue;
		}

		/* Ignore non existing nodes.
		   Note: a fresh (before connected once), intentional diskless peer
		   gets ignored as well by this.
		   A fresh diskful peer counts! (since it has MDF_HAVE_BITMAP) */
		if (!test_bit(__MDF_HAVE_BITMAP, &peer_md->flags) &&
		    !test_bit(__MDF_NODE_EXISTS, &peer_md->flags) &&
		    !test_bit(__MDF_PEER_DEVICE_SEEN, &peer_md->flags))
			continue;

		peer_device = peer_device_by_node_id(device, node_id);

		if (peer_device) {
			is_intentional_diskless = !want_bitmap(peer_device);
			nc = rcu_dereference(peer_device->connection->transport.net_conf);
			is_tiebreaker = rcu_dereference(peer_device->conf)->peer_tiebreaker;
			if (nc && !nc->allow_remote_read) {
				dynamic_drbd_dbg(peer_device,
						 "Excluding from quorum calculation because allow-remote-read = no\n");
				continue;
			}
		} else {
			is_intentional_diskless =
				!test_bit(__MDF_PEER_DEVICE_SEEN, &peer_md->flags);
			is_tiebreaker = true;
		}

		if (is_intentional_diskless && !is_tiebreaker)
			continue;

		repl_state = peer_device ? peer_device->repl_state[NEW] : L_OFF;
		disk_state = peer_device ? peer_device->disk_state[NEW] : D_UNKNOWN;

		if (repl_state == L_OFF) {
			if (is_intentional_diskless)
				/* device should be diskless but is absent */
				qd->missing_diskless++;
			else if (disk_state <= D_OUTDATED ||
				 test_bit(__MDF_PEER_OUTDATED, &peer_md->flags))
				qd->outdated++;
			else if (NODE_MASK(node_id) & quorumless_nodes)
				qd->quorumless++;
			else
				qd->unknown++;
		} else {
			if (disk_state == D_DISKLESS && is_intentional_diskless)
				qd->diskless++;
			else if (disk_state == D_UP_TO_DATE)
				qd->up_to_date++;
			else
				qd->present++;
		}
	}
	rcu_read_unlock();
}

static void __calc_quorum_no_disk(struct drbd_device *device, struct quorum_detail *qd)
{
	struct drbd_resource *resource = device->resource;
	const u64 quorumless_nodes = device->have_quorum[NOW] ? ~resource->members : 0;
	struct drbd_peer_device *peer_device;
	bool is_intentional_diskless;

	if (device->disk_state[NEW] == D_DISKLESS) {
		/* We only want to consider ourselves as a diskless node when
		 * we actually intended to be diskless in the config. Otherwise,
		 * we shouldn't get a vote in the quorum process, so count
		 * ourselves as unknown. */
		if (device->device_conf.intentional_diskless)
			qd->diskless++;
		else
			qd->unknown++;
	}

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		enum drbd_disk_state disk_state;
		enum drbd_repl_state repl_state;
		struct drbd_net_conf *nc;
		bool is_tiebreaker;

		repl_state = peer_device->repl_state[NEW];
		disk_state = peer_device->disk_state[NEW];

		is_intentional_diskless = !want_bitmap(peer_device);
		nc = rcu_dereference(peer_device->connection->transport.net_conf);
		is_tiebreaker = rcu_dereference(peer_device->conf)->peer_tiebreaker;
		if (nc && !nc->allow_remote_read) {
			dynamic_drbd_dbg(peer_device,
					 "Excluding from quorum calculation because allow-remote-read = no\n");
			continue;
		}
		if (is_intentional_diskless && !is_tiebreaker)
			continue;

		if (repl_state == L_OFF) {
			if (is_intentional_diskless)
				/* device should be diskless but is absent */
				qd->missing_diskless++;
			else if (disk_state <= D_OUTDATED)
				qd->outdated++;
			else if (NODE_MASK(peer_device->node_id) & quorumless_nodes)
				qd->quorumless++;
			else
				qd->unknown++;
		} else {
			if (disk_state == D_DISKLESS)
				qd->diskless++;
			else if (disk_state == D_UP_TO_DATE)
				qd->up_to_date++;
			else
				qd->present++;
		}

		if (disk_state == D_UP_TO_DATE && test_bit(PEER_QUORATE, peer_device->flags))
			qd->quorate_peers++;
	}
	rcu_read_unlock();

	/* A diskless node has quorum only through its disk peers. While no connected
	 * UpToDate peer reports quorum, nodes that left are unknown, not quorumless.
	 */
	if (qd->up_to_date && !qd->quorate_peers) {
		qd->unknown += qd->quorumless;
		qd->quorumless = 0;
	}
}

/*
 * Computes the real quorum, including the diskless tiebreaker. The tiebreaker
 * is sticky: it consults the previous result via device->quorum[NOW] (the
 * tracked real quorum, NOT the enforced have_quorum[NOW], which is forced true
 * when quorum is disabled). have_quorum is derived from this afterwards.
 */
static bool calc_quorum(struct drbd_device *device, struct quorum_info *qi)
{
	struct drbd_resource *resource = device->resource;
	int voters, quorum_at, diskless_majority_at, min_redundancy_at;
	struct quorum_detail qd = {};
	bool have_quorum;

	if (device->disk_state[NEW] > D_ATTACHING && get_ldev_if_state(device, D_ATTACHING)) {
		__calc_quorum_with_disk(device, &qd);
		put_ldev(device);
	} else {
		__calc_quorum_no_disk(device, &qd);
	}

	/* Check if a partition containing all missing nodes might have quorum */
	voters = qd.outdated + qd.quorumless + qd.unknown + qd.up_to_date + qd.present;
	quorum_at = calc_quorum_at(resource->res_opts.quorum, voters);
	if (qd.outdated + qd.quorumless + qd.unknown >= quorum_at) {
		/* when the missing nodes have the quorum, give up the quorumless */
		qd.unknown += qd.quorumless;
		qd.quorumless = 0;
	}

	/* When all the absent nodes are D_OUTDATED (no one D_UNKNOWN), we can be
	   sure that the other partition is not able to promote. ->
	   We remove them from the voters. -> We have quorum */
	if (qd.unknown)
		voters = qd.outdated + qd.quorumless + qd.unknown + qd.up_to_date + qd.present;
	else
		voters = qd.up_to_date + qd.present;

	quorum_at = calc_quorum_at(resource->res_opts.quorum, voters);
	diskless_majority_at = calc_quorum_at(QOU_MAJORITY, qd.diskless + qd.missing_diskless);
	min_redundancy_at = calc_quorum_at(resource->res_opts.quorum_min_redundancy, voters);

	if (qi) {
		qi->voters = voters;
		qi->up_to_date = qd.up_to_date;
		qi->present = qd.present;
		qi->quorum_at = quorum_at;
		qi->min_redundancy_at = min_redundancy_at;
	}

	have_quorum = qd.quorate_peers ||
		((qd.up_to_date + qd.present) >= quorum_at && qd.up_to_date >= min_redundancy_at);

	if (!have_quorum && voters != 0 && voters % 2 == 0 && qd.up_to_date + qd.present == quorum_at - 1 &&
		/* It is an even number of nodes (think 2) and we failed by one vote.
		   Check if we have majority of the diskless nodes connected.
		   Using the diskless nodes a tie-breaker! */
	    qd.diskless >= diskless_majority_at && device->quorum[NOW]) {
		have_quorum = true;
		if (!test_bit(TIEBREAKER_QUORUM, &device->flags)) {
			set_bit(TIEBREAKER_QUORUM, &device->flags);
			drbd_info(device, "Would lose quorum, but using tiebreaker logic to keep\n");
		}
	} else {
		clear_bit(TIEBREAKER_QUORUM, &device->flags);
	}

	return have_quorum;
}

static __printf(2, 3) void _drbd_state_err(struct change_context *context, const char *fmt, ...)
{
	struct drbd_resource *resource = context->resource;
	const char *err_str;
	va_list args;

	va_start(args, fmt);
	err_str = kvasprintf(GFP_ATOMIC, fmt, args);
	va_end(args);
	if (!err_str)
		return;
	if (context->flags & CS_VERBOSE)
		drbd_err(resource, "%s\n", err_str);

	if (context->err_str)
		*context->err_str = err_str;
	else
		kfree(err_str);
}

static __printf(2, 3) void drbd_state_err(struct drbd_resource *resource, const char *fmt, ...)
{
	const char *err_str;
	va_list args;

	va_start(args, fmt);
	err_str = kvasprintf(GFP_ATOMIC, fmt, args);
	va_end(args);
	if (!err_str)
		return;
	if (resource->state_change_flags & CS_VERBOSE)
		drbd_err(resource, "%s\n", err_str);

	if (resource->state_change_err_str)
		*resource->state_change_err_str = err_str;
	else
		kfree(err_str);
}

/* Without a disk of our own, we know the data generation we expose. A peer
 * that holds an ancestor of it lacks writes that reached other peers only.
 * It must not become Primary: the downgrade in
 * diskless_with_peers_different_current_uuids() changes only our view of it.
 */
static bool peer_behind_exposed_data(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	u64 exposed = device->exposed_data_uuid & ~UUID_PRIMARY;

	return device->disk_state[NEW] == D_DISKLESS && exposed &&
		peer_device->disk_state[NEW] > D_INCONSISTENT &&
		(peer_device->current_uuid & ~UUID_PRIMARY) != exposed &&
		peer_data_is_ancestor_of_mine(peer_device);
}

/* invalidate or invalidate-remote, here or on a peer. From Established,
 * StartingSync is always one of them. WFBitMap is one only as a cluster-wide
 * state change: CS_CLUSTER_WIDE where it starts, CS_PREPARE where a peer asks
 * for it. A handshake gets to WFBitMap with a local state change.
 */
static bool starts_resync_on_request(struct drbd_peer_device *peer_device)
{
	enum chg_state_flags flags = peer_device->device->resource->state_change_flags;
	enum drbd_repl_state *repl_state = peer_device->repl_state;

	if (repl_state[OLD] != L_ESTABLISHED)
		return false;
	if (repl_state[NEW] == L_STARTING_SYNC_S || repl_state[NEW] == L_STARTING_SYNC_T)
		return true;
	return (repl_state[NEW] == L_WF_BITMAP_S || repl_state[NEW] == L_WF_BITMAP_T) &&
		(flags & (CS_CLUSTER_WIDE | CS_PREPARE));
}

/* A graceful disconnect or detach, here or on a peer, or a requested resync
 * start. A quorum loss without one of these happened before this state change;
 * refusing it would only hide it.
 * A peer's graceful disconnect reaches us as C_TEAR_DOWN; a connection loss
 * is a hard state change and does not get here.
 */
static bool removes_a_vote_on_request(struct drbd_device *device)
{
	enum drbd_disk_state *disk_state = device->disk_state;
	struct drbd_peer_device *peer_device;

	if (disk_state[OLD] > D_DETACHING && disk_state[NEW] == D_DETACHING)
		return true;

	for_each_peer_device_rcu(peer_device, device) {
		enum drbd_conn_state *cstate = peer_device->connection->cstate;
		enum drbd_disk_state *peer_disk_state = peer_device->disk_state;

		if (cstate[OLD] >= C_CONNECTED &&
		    (cstate[NEW] == C_DISCONNECTING || cstate[NEW] == C_TEAR_DOWN))
			return true;
		if (starts_resync_on_request(peer_device))
			return true;
		if (cstate[NEW] >= C_CONNECTED && peer_disk_state[OLD] >= D_INCONSISTENT &&
		    (peer_disk_state[NEW] == D_DETACHING || peer_disk_state[NEW] == D_DISKLESS))
			return true;
	}
	return false;
}

static enum drbd_state_rv __is_valid_soft_transition(struct drbd_resource *resource)
{
	enum drbd_role *role = resource->role;
	bool *fail_io = resource->fail_io;
	struct drbd_connection *connection;
	struct drbd_device *device;
	bool in_handshake = false;
	int vnr;

	/* See drbd_state_sw_errors in drbd_strings.c */

	if (role[OLD] != R_PRIMARY && role[NEW] == R_PRIMARY) {
		for_each_connection_rcu(connection, resource) {
			struct drbd_net_conf *nc;

			nc = rcu_dereference(connection->transport.net_conf);
			if (!nc || nc->two_primaries)
				continue;
			if (connection->peer_role[NEW] == R_PRIMARY)
				return SS_TWO_PRIMARIES;
		}
	}

	for_each_connection_rcu(connection, resource) {
		struct drbd_peer_device *peer_device;

		idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
			if (test_bit(HOLDING_UUID_READ_LOCK, peer_device->flags) &&
			    peer_device->repl_state[NOW] == L_OFF) {
				in_handshake = true;
				goto handshake_found;
			}
		}
	}
handshake_found:

	if (in_handshake && role[OLD] != R_PRIMARY && role[NEW] == R_PRIMARY)
		return SS_IN_TRANSIENT_STATE;

	if (role[OLD] == R_SECONDARY && role[NEW] == R_PRIMARY && fail_io[NEW])
		return SS_DEVICE_IN_USE;

	for_each_connection_rcu(connection, resource) {
		enum drbd_conn_state *cstate = connection->cstate;
		enum drbd_role *peer_role = connection->peer_role;
		struct drbd_peer_device *peer_device;
		struct drbd_net_conf *nc;
		bool two_primaries;

		if (cstate[NEW] == C_DISCONNECTING && cstate[OLD] == C_STANDALONE)
			return SS_ALREADY_STANDALONE;

		if (cstate[NEW] == C_CONNECTING && cstate[OLD] < C_UNCONNECTED)
			return SS_NO_NET_CONFIG;

		if (cstate[NEW] == C_DISCONNECTING && cstate[OLD] == C_UNCONNECTED)
			return SS_IN_TRANSIENT_STATE;

		nc = rcu_dereference(connection->transport.net_conf);
		two_primaries = nc ? nc->two_primaries : false;
		if (peer_role[NEW] == R_PRIMARY && peer_role[OLD] != R_PRIMARY && !two_primaries) {
			if (role[NOW] == R_PRIMARY)
				return SS_TWO_PRIMARIES;
			if (!fail_io[NEW]) {
				idr_for_each_entry(&resource->devices, device, vnr) {
					if (!device->writable && device->open_cnt)
						return SS_PRIMARY_READER;
					/*
					 * One might be tempted to add "|| open_rw_cont" here.
					 * That is wrong. The promotion of a rw opener will be
					 * handled in its own two-phase commit.
					 * Returning SS_PRIMARY_READER for a rw_opener might
					 * causes confusion for the caller, if that then waits
					 * for the read-only openers to go away.
					 */
				}
			}
		}

		if (peer_role[OLD] == R_SECONDARY && peer_role[NEW] == R_PRIMARY) {
			idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
				if (peer_behind_exposed_data(peer_device)) {
					u64 exposed = peer_device->device->exposed_data_uuid;

					drbd_warn(peer_device,
						  "Refusing promotion, peer's data is older than %016llX\n",
						  (unsigned long long)exposed);
					return SS_NO_UP_TO_DATE_DISK;
				}
			}
		}
	}

	idr_for_each_entry(&resource->devices, device, vnr) {
		enum drbd_disk_state *disk_state = device->disk_state;
		struct drbd_peer_device *peer_device;
		bool any_disk_up_to_date[2];
		enum which_state which;
		int nr_negotiating = 0;

		if (in_handshake &&
		    ((disk_state[OLD] < D_ATTACHING && disk_state[NEW] == D_ATTACHING) ||
		     (disk_state[OLD] > D_DETACHING && disk_state[NEW] == D_DETACHING)))
			return SS_IN_TRANSIENT_STATE;

		if (role[OLD] == R_PRIMARY && role[NEW] == R_SECONDARY && device->writable &&
		    !(resource->state_change_flags & CS_FS_IGN_OPENERS))
			return SS_DEVICE_IN_USE;

		if (disk_state[NEW] > D_ATTACHING && disk_state[OLD] == D_DISKLESS)
			return SS_IS_DISKLESS;

		if (disk_state[NEW] == D_OUTDATED && disk_state[OLD] < D_OUTDATED &&
		    disk_state[OLD] != D_ATTACHING && disk_state[OLD] != D_NEGOTIATING) {
			/* Do not allow outdate of inconsistent or diskless.
			   But we have to allow Inconsistent -> Outdated if a resync
			   finishes over one connection, and is paused on other connections */

			for_each_peer_device_rcu(peer_device, device) {
				enum drbd_repl_state *repl_state = peer_device->repl_state;

				if (repl_state[OLD] == L_SYNC_TARGET && repl_state[NEW] == L_ESTABLISHED)
					goto allow;
			}
			return SS_LOWER_THAN_OUTDATED;
		}
allow:

		for (which = OLD; which <= NEW; which++)
			any_disk_up_to_date[which] = drbd_data_accessible(device, which);

		/* Prevent becoming primary while there is not data accessible
		   and prevent detach or disconnect while primary */
		if (!(role[OLD] == R_PRIMARY && !any_disk_up_to_date[OLD]) &&
		     (role[NEW] == R_PRIMARY && !any_disk_up_to_date[NEW]))
			return SS_NO_UP_TO_DATE_DISK;

		/* Prevent detach or disconnect while held open read only */
		if (!device->writable && device->open_cnt &&
		    any_disk_up_to_date[OLD] && !any_disk_up_to_date[NEW])
			return SS_NO_UP_TO_DATE_DISK;

		if (disk_state[NEW] == D_NEGOTIATING)
			nr_negotiating++;

		/* Prevent promote when there is no quorum and
		 * prevent a graceful disconnect, a detach or a requested resync
		 * that would kill quorum. Any other quorum loss, the lost-peer
		 * change's among them, is left to on-no-quorum.
		 */
		if (role[NEW] == R_PRIMARY && !device->have_quorum[NEW] &&
		    (role[OLD] == R_SECONDARY ||
		     (device->have_quorum[OLD] &&
		      !(resource->state_change_flags & CS_LOST_PEER) &&
		      removes_a_vote_on_request(device)))) {
			struct quorum_info qi;

			calc_quorum(device, &qi);

			if (disk_state[NEW] <= D_ATTACHING)
				drbd_state_err(resource, "no UpToDate peer with quorum");
			else if (qi.up_to_date + qi.present < qi.quorum_at)
				drbd_state_err(resource, "%d of %d nodes visible, need %d for quorum",
					       qi.up_to_date + qi.present, qi.voters, qi.quorum_at);
			else if (qi.up_to_date < qi.min_redundancy_at)
				drbd_state_err(resource, "%d of %d nodes up_to_date, need %d for "
					       "quorum-minimum-redundancy",
					       qi.up_to_date, qi.voters, qi.min_redundancy_at);
			return SS_NO_QUORUM;
		}

		for_each_peer_device_rcu(peer_device, device) {
			enum drbd_disk_state *peer_disk_state = peer_device->disk_state;
			enum drbd_repl_state *repl_state = peer_device->repl_state;

			if (peer_disk_state[NEW] == D_NEGOTIATING)
				nr_negotiating++;

			if (nr_negotiating > 1)
				return SS_IN_TRANSIENT_STATE;

			if (peer_device->connection->fencing_policy >= FP_RESOURCE &&
			    !(role[OLD] == R_PRIMARY && repl_state[OLD] < L_ESTABLISHED && !(peer_disk_state[OLD] <= D_OUTDATED)) &&
			     (role[NEW] == R_PRIMARY && repl_state[NEW] < L_ESTABLISHED && !(peer_disk_state[NEW] <= D_OUTDATED)))
				return SS_PRIMARY_NOP;

			if (!(repl_state[OLD] > L_ESTABLISHED && disk_state[OLD] < D_INCONSISTENT) &&
			     (repl_state[NEW] > L_ESTABLISHED && disk_state[NEW] < D_INCONSISTENT))
				return SS_NO_LOCAL_DISK;

			if (!(repl_state[OLD] > L_ESTABLISHED && peer_disk_state[OLD] < D_INCONSISTENT) &&
			     (repl_state[NEW] > L_ESTABLISHED && peer_disk_state[NEW] < D_INCONSISTENT))
				return SS_NO_REMOTE_DISK;

			if (disk_state[OLD] > D_OUTDATED && disk_state[NEW] == D_OUTDATED &&
			    !local_disk_may_be_outdated(device))
				return SS_CONNECTED_OUTDATES;

			if (!(repl_state[OLD] == L_VERIFY_S || repl_state[OLD] == L_VERIFY_T) &&
			     (repl_state[NEW] == L_VERIFY_S || repl_state[NEW] == L_VERIFY_T)) {
				struct drbd_net_conf *nc;

				nc = rcu_dereference(peer_device->connection->transport.net_conf);
				if (!nc || nc->verify_alg[0] == 0)
					return SS_NO_VERIFY_ALG;
			}

			if (!(repl_state[OLD] == L_VERIFY_S || repl_state[OLD] == L_VERIFY_T) &&
			     (repl_state[NEW] == L_VERIFY_S || repl_state[NEW] == L_VERIFY_T) &&
				  peer_device->connection->agreed_pro_version < 88)
				return SS_NOT_SUPPORTED;

			if (repl_is_sync_source(repl_state[OLD]) &&
					repl_state[NEW] == L_WF_BITMAP_S)
				return SS_RESYNC_RUNNING;

			if (repl_is_sync_target(repl_state[OLD]) &&
					repl_state[NEW] == L_WF_BITMAP_T)
				return SS_RESYNC_RUNNING;

			if (repl_state[NEW] != repl_state[OLD] &&
			    (repl_state[NEW] == L_STARTING_SYNC_T || repl_state[NEW] == L_STARTING_SYNC_S) &&
			    repl_state[OLD] > L_ESTABLISHED)
				return SS_RESYNC_RUNNING;

			if ((repl_state[NEW] == L_VERIFY_S || repl_state[NEW] == L_VERIFY_T) && repl_state[OLD] < L_ESTABLISHED)
				return SS_NEED_CONNECTION;

			if ((repl_state[NEW] == L_VERIFY_S || repl_state[NEW] == L_VERIFY_T) &&
			    repl_state[NEW] != repl_state[OLD] && repl_state[OLD] > L_ESTABLISHED)
				return SS_RESYNC_RUNNING;

			if ((repl_state[NEW] == L_STARTING_SYNC_S || repl_state[NEW] == L_STARTING_SYNC_T) &&
			    repl_state[OLD] < L_ESTABLISHED)
				return SS_NEED_CONNECTION;

			if ((repl_state[NEW] == L_SYNC_TARGET || repl_state[NEW] == L_SYNC_SOURCE)
			    && repl_state[OLD] < L_OFF)
				return SS_NEED_CONNECTION; /* No NetworkFailure -> SyncTarget etc... */

			if ((peer_disk_state[NEW] > D_DISKLESS && peer_disk_state[NEW] != D_UNKNOWN) &&
			    peer_disk_state[OLD] == D_DISKLESS && !want_bitmap(peer_device))
				return SS_ATTACH_NO_BITMAP;  /* peer with --bitmap=no wannts to attach ??? */
		}
	}

	return SS_SUCCESS;
}

/**
 * is_valid_soft_transition() - Returns an SS_ error code if state[NEW] is not valid
 *
 * "Soft" transitions are voluntary state changes which drbd may decline, such
 * as a user request to promote a resource to primary.  Opposed to that are
 * involuntary or "hard" transitions like a network connection loss.
 *
 * When deciding if a "soft" transition should be allowed, "hard" transitions
 * may already have forced the resource into a critical state.  It may take
 * several "soft" transitions to get the resource back to normal.  To allow
 * those, rather than checking if the desired new state is valid, we can only
 * check if the desired new state is "at least as good" as the current state.
 *
 * @resource:	DRBD resource
 */
static enum drbd_state_rv is_valid_soft_transition(struct drbd_resource *resource)
{
	enum drbd_state_rv rv;

	rcu_read_lock();
	rv = __is_valid_soft_transition(resource);
	rcu_read_unlock();

	return rv;
}

static enum drbd_state_rv
is_valid_conn_transition(enum drbd_conn_state oc, enum drbd_conn_state nc)
{
	/* no change -> nothing to do, at least for the connection part */
	if (oc == nc)
		return SS_NOTHING_TO_DO;

	/* disconnect of an unconfigured connection does not make sense */
	if (oc == C_STANDALONE && nc == C_DISCONNECTING)
		return SS_ALREADY_STANDALONE;

	/* from C_STANDALONE, we start with C_UNCONNECTED */
	if (oc == C_STANDALONE && nc != C_UNCONNECTED)
		return SS_NEED_CONNECTION;

	/* After a network error only C_UNCONNECTED or C_DISCONNECTING may follow. */
	if (oc >= C_TIMEOUT && oc <= C_TEAR_DOWN && nc != C_UNCONNECTED && nc != C_DISCONNECTING)
		return SS_IN_TRANSIENT_STATE;

	/* After C_DISCONNECTING only C_STANDALONE may follow */
	if (oc == C_DISCONNECTING && nc != C_STANDALONE)
		return SS_IN_TRANSIENT_STATE;

	return SS_SUCCESS;
}


/**
 * is_valid_transition() - Returns an SS_ error code if the state transition is not possible
 * This limits hard state transitions. Hard state transitions are facts there are
 * imposed on DRBD by the environment. E.g. disk broke or network broke down.
 * But those hard state transitions are still not allowed to do everything.
 * @resource: DRBD resource.
 */
static enum drbd_state_rv is_valid_transition(struct drbd_resource *resource)
{
	enum drbd_state_rv rv;
	struct drbd_connection *connection;
	struct drbd_device *device;
	int vnr;

	for_each_connection(connection, resource) {
		rv = is_valid_conn_transition(connection->cstate[OLD], connection->cstate[NEW]);
		if (rv < SS_SUCCESS)
			return rv;
	}

	idr_for_each_entry(&resource->devices, device, vnr) {
		/* we cannot fail (again) if we already detached */
		if ((device->disk_state[NEW] == D_FAILED || device->disk_state[NEW] == D_DETACHING) &&
		    device->disk_state[OLD] == D_DISKLESS) {
			return SS_IS_DISKLESS;
		}
	}

	return SS_SUCCESS;
}

static bool is_sync_target_other_c(struct drbd_peer_device *ign_peer_device)
{
	struct drbd_device *device = ign_peer_device->device;
	struct drbd_peer_device *peer_device;

	for_each_peer_device(peer_device, device) {
		enum drbd_repl_state r;

		if (peer_device == ign_peer_device)
			continue;

		r = peer_device->repl_state[NEW];
		if (r == L_SYNC_TARGET || r == L_PAUSED_SYNC_T)
			return true;
	}

	return false;
}

static void drbd_start_other_targets_paused(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_peer_device *p;

	for_each_peer_device(p, device) {
		if (p == peer_device)
			continue;

		if (p->disk_state[NEW] >= D_INCONSISTENT && p->repl_state[NEW] == L_ESTABLISHED)
			p->repl_state[NEW] = L_PAUSED_SYNC_T;
	}
}

static bool drbd_is_sync_target_candidate(struct drbd_peer_device *peer_device)
{
	if (!repl_is_sync_target(peer_device->repl_state[NEW]))
		return false;

	if (peer_device->resync_susp_dependency[NEW] ||
			peer_device->resync_susp_peer[NEW] ||
			peer_device->resync_susp_user[NEW] ||
			peer_device->resync_susp_max_parallel[NEW])
		return false;

	if (peer_device->disk_state[NEW] < D_OUTDATED)
		return false;

	return true;

}

static void drbd_select_sync_target(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	struct drbd_peer_device *target_current = NULL;
	struct drbd_peer_device *target_active = NULL;
	struct drbd_peer_device *target_desired = NULL;

	/* Find current and active resync peers. */
	for_each_peer_device_rcu(peer_device, device) {
		if (peer_device->repl_state[OLD] == L_SYNC_TARGET && drbd_is_sync_target_candidate(peer_device))
			target_current = peer_device;

		if (peer_device->resync_active[NEW])
			target_active = peer_device;
	}

	/* Choose desired resync peer. */
	for_each_peer_device_rcu(peer_device, device) {
		if (!drbd_is_sync_target_candidate(peer_device))
			continue;

		if (target_desired && drbd_bm_total_weight(peer_device) > drbd_bm_total_weight(target_desired))
			continue;

		target_desired = peer_device;
	}

	/* Keep current resync target if the alternative has less than 1MiB
	 * storage (256 bits) less to resync. */
	if (target_current && target_desired &&
			drbd_bm_total_weight(target_current) < drbd_bm_total_weight(target_desired) + 256UL)
		target_desired = target_current;

	/* Do not activate/unpause a resync if some other is still active. */
	if (target_desired && target_active && target_desired != target_active)
		target_desired = NULL;

	/* Activate resync (if not already active). */
	if (target_desired)
		target_desired->resync_active[NEW] = true;

	/* Make sure that the targets are correctly paused/unpaused. */
	for_each_peer_device_rcu(peer_device, device) {
		enum drbd_repl_state *repl_state = peer_device->repl_state;

		peer_device->resync_susp_other_c[NEW] = target_desired && peer_device != target_desired;

		if (!repl_is_sync_target(repl_state[NEW]))
			continue;

		peer_device->repl_state[NEW] = peer_device == target_desired ? L_SYNC_TARGET : L_PAUSED_SYNC_T;
	}
}

static bool drbd_change_to_inconsistent(enum drbd_disk_state *disk_state,
		enum drbd_conn_state *cstate)
{
	return !(disk_state[OLD] == D_INCONSISTENT && cstate[OLD] == C_CONNECTED) &&
		(disk_state[NEW] == D_INCONSISTENT && cstate[NEW] == C_CONNECTED);
}

static bool peer_is_sync_target(enum drbd_repl_state peer_repl_state)
{
	switch (peer_repl_state) {
	case L_WF_BITMAP_T:
	case L_STARTING_SYNC_T:
	case L_WF_SYNC_UUID:
	case L_SYNC_TARGET:
	case L_PAUSED_SYNC_T:
		return true;
	default:
		return false;
	}
}

/* As sync source we lower the peer disk state ourselves. Until the peer
 * reports a sync target state, neither persist nor keep that on its own.
 */
static bool peer_outdated_unconfirmed(struct drbd_peer_device *peer_device,
				      enum which_state which)
{
	switch (peer_device->repl_state[which]) {
	case L_WF_BITMAP_S:
	case L_STARTING_SYNC_S:
	case L_SYNC_SOURCE:
	case L_PAUSED_SYNC_S:
		return !peer_is_sync_target(READ_ONCE(peer_device->last_repl_state));
	default:
		return false;
	}
}

static void sanitize_state(struct drbd_resource *resource)
{
	enum drbd_role *role = resource->role;
	struct drbd_connection *connection;
	struct drbd_device *device;
	bool maybe_crashed_primary = false;
	bool volume_lost_data_access = false;
	bool volume_gained_data_access = false;
	bool volumes_have_data_access = true;
	bool resource_has_quorum = true;
	int connected_primaries = 0;
	int vnr;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		enum drbd_conn_state *cstate = connection->cstate;

		if (cstate[NEW] < C_CONNECTED)
			connection->peer_role[NEW] = R_UNKNOWN;

		if (connection->peer_role[OLD] == R_PRIMARY && cstate[OLD] == C_CONNECTED &&
		    ((cstate[NEW] >= C_TIMEOUT && cstate[NEW] <= C_PROTOCOL_ERROR) ||
		     (cstate[NEW] == C_DISCONNECTING && resource->state_change_flags & CS_HARD)))
			/* implies also C_BROKEN_PIPE and C_NETWORK_FAILURE */
			maybe_crashed_primary = true;

		if (connection->peer_role[NEW] == R_PRIMARY)
			connected_primaries++;
	}

	idr_for_each_entry(&resource->devices, device, vnr) {
		struct drbd_peer_device *peer_device;
		enum drbd_disk_state *disk_state = device->disk_state;
		bool lost_connection = false;
		bool have_good_peer = false;

		if (disk_state[OLD] == D_DISKLESS && disk_state[NEW] == D_DETACHING)
			disk_state[NEW] = D_DISKLESS;

		if ((resource->state_change_flags & CS_IGN_OUTD_FAIL) &&
		    disk_state[OLD] < D_OUTDATED && disk_state[NEW] == D_OUTDATED)
			disk_state[NEW] = disk_state[OLD];

		if (disk_state[NEW] == D_NEGOTIATING) {
			int all = 0, target = 0, no_result = 0;
			bool up_to_date_neighbor = false;

			if (disk_state[OLD] != D_NEGOTIATING) {
				for_each_peer_device_rcu(peer_device, device)
					peer_device->negotiation_result = L_NEGOTIATING;
			}

			for_each_peer_device_rcu(peer_device, device) {
				enum drbd_repl_state repl_state = peer_device->repl_state[NEW];
				enum drbd_repl_state nr = peer_device->negotiation_result;
				enum drbd_disk_state pdsk = peer_device->disk_state[NEW];

				if (pdsk < D_NEGOTIATING || repl_state == L_OFF)
					continue;

				if (pdsk == D_UP_TO_DATE)
					up_to_date_neighbor = true;

				all++;
				if (nr == L_NEG_NO_RESULT)
					no_result++;
				else if (nr == L_NEGOTIATING)
					goto stay_negotiating;
				else if (nr == L_WF_BITMAP_T)
					target++;
				else if (nr != L_ESTABLISHED && nr != L_WF_BITMAP_S)
					drbd_err(peer_device, "Unexpected nr = %s\n", drbd_repl_str(nr));
			}

			/* negotiation finished */
			if (no_result > 0 && no_result == all)
				disk_state[NEW] = D_DETACHING;
			else if (target)
				disk_state[NEW] = D_INCONSISTENT;
			else
				disk_state[NEW] = up_to_date_neighbor ? D_UP_TO_DATE :
					/* ldev_safe: dstate */ disk_state_from_md(device);

			for_each_peer_device_rcu(peer_device, device) {
				enum drbd_repl_state nr = peer_device->negotiation_result;

				if (peer_device->connection->cstate[NEW] < C_CONNECTED ||
				    nr == L_NEGOTIATING)
					continue;

				if (nr == L_NEG_NO_RESULT)
					nr = L_ESTABLISHED;

				if (nr == L_WF_BITMAP_S && disk_state[NEW] == D_INCONSISTENT) {
					/* Should be sync source for one peer and sync
					   target for an other peer. Delay the sync source
					   role */
					nr = L_PAUSED_SYNC_S;
					peer_device->resync_susp_other_c[NEW] = true;
					drbd_warn(peer_device, "Finish me\n");
				}
				peer_device->repl_state[NEW] = nr;
			}
		}
stay_negotiating:

		for_each_peer_device_rcu(peer_device, device) {
			enum drbd_repl_state *repl_state = peer_device->repl_state;
			enum drbd_disk_state *peer_disk_state = peer_device->disk_state;
			struct drbd_connection *connection = peer_device->connection;
			enum drbd_conn_state *cstate = connection->cstate;

			if (peer_disk_state[NEW] == D_UP_TO_DATE &&
			    (device->exposed_data_uuid & ~UUID_PRIMARY) ==
			    (peer_device->current_uuid & ~UUID_PRIMARY))
				have_good_peer = true;

			if (repl_state[NEW] < L_ESTABLISHED) {
				peer_device->resync_susp_peer[NEW] = false;
				if (peer_disk_state[NEW] > D_UNKNOWN ||
				    peer_disk_state[NEW] < D_INCONSISTENT ||
				    (peer_disk_state[NEW] == peer_disk_state[OLD] &&
				     peer_outdated_unconfirmed(peer_device, OLD)))
					peer_disk_state[NEW] = D_UNKNOWN;
			}
			if (repl_state[OLD] >= L_ESTABLISHED && repl_state[NEW] < L_ESTABLISHED) {
				lost_connection = true;
				peer_device->resync_active[NEW] = false;
			}

			/* Clear the aftr_isp when becoming unconfigured */
			if (cstate[NEW] == C_STANDALONE &&
			    disk_state[NEW] == D_DISKLESS &&
			    role[NEW] == R_SECONDARY)
				peer_device->resync_susp_dependency[NEW] = false;

			/* Abort resync if a disk fails/detaches */
			if (repl_state[NEW] > L_ESTABLISHED &&
			    (disk_state[NEW] <= D_FAILED ||
			     peer_disk_state[NEW] <= D_FAILED)) {
				repl_state[NEW] = L_ESTABLISHED;
				clear_bit(RECONCILIATION_RESYNC, peer_device->flags);
				clear_bit(RECONCILE_UNSTABLE_TARGET, peer_device->flags);
				peer_device->resync_active[NEW] = false;
			}

			/* Suspend IO while fence-peer handler runs (peer lost) */
			if (connection->fencing_policy == FP_STONITH &&
			    (role[NEW] == R_PRIMARY &&
			     repl_state[NEW] < L_ESTABLISHED &&
			     peer_disk_state[NEW] == D_UNKNOWN) &&
			    (role[OLD] != R_PRIMARY ||
			     peer_disk_state[OLD] != D_UNKNOWN))
				connection->susp_fen[NEW] = true;
		}

		drbd_select_sync_target(device);

		for_each_peer_device_rcu(peer_device, device) {
			enum drbd_repl_state *repl_state = peer_device->repl_state;
			enum drbd_disk_state *peer_disk_state = peer_device->disk_state;
			struct drbd_connection *connection = peer_device->connection;
			enum drbd_disk_state min_disk_state, max_disk_state;
			enum drbd_disk_state min_peer_disk_state, max_peer_disk_state;
			enum drbd_role *peer_role = connection->peer_role;
			bool uuids_match, cond;

			/* Pause a SyncSource until it finishes resync as target on other connections */
			if (repl_state[OLD] != L_SYNC_SOURCE && repl_state[NEW] == L_SYNC_SOURCE &&
			    is_sync_target_other_c(peer_device))
				peer_device->resync_susp_other_c[NEW] = true;

			if (resync_suspended(peer_device, NEW)) {
				if (repl_state[NEW] == L_SYNC_SOURCE)
					repl_state[NEW] = L_PAUSED_SYNC_S;
			} else {
				if (repl_state[NEW] == L_PAUSED_SYNC_S)
					repl_state[NEW] = L_SYNC_SOURCE;
			}

			/* Implication of the repl state on other peer's repl state */
			if (repl_state[OLD] != L_STARTING_SYNC_T && repl_state[NEW] == L_STARTING_SYNC_T)
				drbd_start_other_targets_paused(peer_device);

			/* D_CONSISTENT vanish when we get connected (pre 9.0) */
			if (connection->agreed_pro_version < 110 &&
			    repl_state[NEW] >= L_ESTABLISHED && repl_state[NEW] < L_AHEAD) {
				if (disk_state[NEW] == D_CONSISTENT)
					disk_state[NEW] = D_UP_TO_DATE;
				if (peer_disk_state[NEW] == D_CONSISTENT)
					peer_disk_state[NEW] = D_UP_TO_DATE;
			}

			/* Implications of the repl state on the disk states */
			min_disk_state = D_DISKLESS;
			max_disk_state = D_UP_TO_DATE;
			min_peer_disk_state = D_INCONSISTENT;
			max_peer_disk_state = D_UNKNOWN;
			switch (repl_state[NEW]) {
			case L_OFF:
				/* values from above */
				break;
			case L_WF_BITMAP_T:
			case L_STARTING_SYNC_T:
			case L_WF_SYNC_UUID:
			case L_BEHIND:
				min_disk_state = D_INCONSISTENT;
				max_disk_state = D_OUTDATED;
				min_peer_disk_state = D_INCONSISTENT;
				max_peer_disk_state = D_UP_TO_DATE;
				break;
			case L_VERIFY_S:
			case L_VERIFY_T:
				min_disk_state = D_INCONSISTENT;
				max_disk_state = D_UP_TO_DATE;
				min_peer_disk_state = D_INCONSISTENT;
				max_peer_disk_state = D_UP_TO_DATE;
				break;
			case L_ESTABLISHED:
				min_disk_state = D_DISKLESS;
				max_disk_state = D_UP_TO_DATE;
				min_peer_disk_state = D_DISKLESS;
				max_peer_disk_state = D_UP_TO_DATE;
				break;
			case L_WF_BITMAP_S:
			case L_PAUSED_SYNC_S:
			case L_STARTING_SYNC_S:
			case L_AHEAD:
				min_disk_state = D_INCONSISTENT;
				max_disk_state = D_UP_TO_DATE;
				min_peer_disk_state = D_INCONSISTENT;
				max_peer_disk_state = D_CONSISTENT; /* D_OUTDATED would be nice. But explicit outdate necessary*/
				break;
			case L_PAUSED_SYNC_T:
			case L_SYNC_TARGET:
				min_disk_state = D_INCONSISTENT;
				max_disk_state = D_INCONSISTENT;
				min_peer_disk_state = D_INCONSISTENT;
				max_peer_disk_state = D_UP_TO_DATE;
				break;
			case L_SYNC_SOURCE:
				min_disk_state = D_INCONSISTENT;
				max_disk_state = D_UP_TO_DATE;
				min_peer_disk_state = D_INCONSISTENT;
				max_peer_disk_state = D_INCONSISTENT;
				break;
			}

			/* Implications of the repl state on the disk states */
			if (disk_state[NEW] > max_disk_state)
				disk_state[NEW] = max_disk_state;

			if (disk_state[NEW] < min_disk_state)
				disk_state[NEW] = min_disk_state;

			if (peer_disk_state[NEW] > max_peer_disk_state)
				peer_disk_state[NEW] = max_peer_disk_state;

			if (peer_disk_state[NEW] < min_peer_disk_state)
				peer_disk_state[NEW] = min_peer_disk_state;

			/* A detach is a cluster wide transaction. The peer_disk_state updates
			   are coming in while we have it prepared. When the cluster wide
			   state change gets committed prevent D_DISKLESS -> D_FAILED */
			if (peer_disk_state[OLD] == D_DISKLESS &&
			    (peer_disk_state[NEW] == D_FAILED || peer_disk_state[NEW] == D_DETACHING))
				peer_disk_state[NEW] = D_DISKLESS;

			/* Upgrade myself from D_OUTDATED if..
			   1) We connect to stable D_UP_TO_DATE(or D_CONSISTENT) peer without resync
			   2) The peer just became stable
			   3) the peer was stable and just became D_UP_TO_DATE */
			if (repl_state[NEW] == L_ESTABLISHED && disk_state[NEW] == D_OUTDATED &&
			    peer_disk_state[NEW] >= D_CONSISTENT &&
			    test_bit(UUIDS_RECEIVED, peer_device->flags) &&
			    peer_device->uuid_flags & UUID_FLAG_STABLE &&
			    (repl_state[OLD] < L_ESTABLISHED ||
			     peer_device->uuid_flags & UUID_FLAG_GOT_STABLE ||
			     peer_disk_state[OLD] == D_OUTDATED))
				disk_state[NEW] = peer_disk_state[NEW];

			/* The attempted resync made us D_OUTDATED, roll that back in case */
			if (repl_state[OLD] == L_WF_BITMAP_T && repl_state[NEW] == L_OFF &&
			    disk_state[NEW] == D_OUTDATED && stable_up_to_date_neighbor(device) &&
			    /* ldev_safe: repl_state[OLD] */ may_be_up_to_date(device, NEW))
				disk_state[NEW] = D_UP_TO_DATE;

			/* clause intentional here, the D_CONSISTENT form above might trigger this */
			if (repl_state[OLD] < L_ESTABLISHED && repl_state[NEW] >= L_ESTABLISHED &&
			    disk_state[NEW] == D_CONSISTENT &&
			    /* ldev_safe: repl_state[NEW] */ may_be_up_to_date(device, NEW))
				disk_state[NEW] = D_UP_TO_DATE;

			/* Follow a neighbor that goes from D_CONSISTENT TO D_UP_TO_DATE */
			if (disk_state[NEW] == D_CONSISTENT &&
			    peer_disk_state[OLD] == D_CONSISTENT &&
			    peer_disk_state[NEW] == D_UP_TO_DATE &&
			    peer_device->uuid_flags & UUID_FLAG_STABLE)
				disk_state[NEW] = D_UP_TO_DATE;

			peer_device->uuid_flags &= ~UUID_FLAG_GOT_STABLE;

			uuids_match =
				(peer_device->current_uuid & ~UUID_PRIMARY) ==
				(drbd_current_uuid(device) & ~UUID_PRIMARY);

			if (peer_role[OLD] == R_UNKNOWN && peer_role[NEW] == R_PRIMARY &&
			    peer_disk_state[NEW] == D_DISKLESS && disk_state[NEW] >= D_NEGOTIATING) {
				/* Got connected to a diskless primary */
				if (uuids_match && !is_sync_target_other_c(peer_device)) {
					if (device->disk_state[NOW] < D_UP_TO_DATE) {
						drbd_info(peer_device, "Upgrading local disk to D_UP_TO_DATE since current UUID matches.\n");
						disk_state[NEW] = D_UP_TO_DATE;
					}
				} else {
					set_bit(TRY_TO_GET_RESYNC, &device->flags);
					if (disk_state[NEW] == D_UP_TO_DATE) {
						drbd_info(peer_device, "Downgrading local disk to D_CONSISTENT since current UUID differs.\n");
						disk_state[NEW] = D_CONSISTENT;
						/* This is a "safety net"; it can only happen if fencing and quorum
						   are both disabled. This alone would be racy, look for
						   "Do not trust this guy!" (see also may_return_to_up_to_date()) */
					}
				}
			}

			if (connection->agreed_features & DRBD_FF_RS_SKIP_UUID)
				cond = (have_good_peer || device->exposed_data_uuid) &&
				       peer_disk_state[OLD] != D_UP_TO_DATE &&
				       (device->exposed_data_uuid & ~UUID_PRIMARY) !=
				       (peer_device->current_uuid & ~UUID_PRIMARY);
			else
				cond = peer_disk_state[OLD] == D_UNKNOWN &&
					role[NEW] == R_PRIMARY && !uuids_match;

			if (disk_state[NEW] == D_DISKLESS && peer_disk_state[NEW] == D_UP_TO_DATE &&
			    cond && !test_bit(RECONCILE_INJECT_CUR_UUID, peer_device->flags)) {
				/* Do not trust this guy!
				   He wants to be D_UP_TO_DATE, but has a different current
				   UUID. Do not accept him as D_UP_TO_DATE but downgrade that to
				   D_CONSISTENT here.

				   Exception: a peer we have armed for predecessor-relabel
				   (RECONCILE_INJECT_CUR_UUID) legitimately presents the
				   predecessor UUID (!= our unconfirmed current).  We asserted it
				   D_UP_TO_DATE deliberately -- it holds a complete generation and
				   diskless_primary_can_replay_to() gated the arming -- and will
				   relabel it to the current generation post-handshake.  Keep it
				   UpToDate so it provides data access and the relabel can fire.
				*/
				peer_disk_state[NEW] = D_CONSISTENT;
			}
		} /* Finish the state clamping before considering consequences. */

		for_each_peer_device_rcu(peer_device, device) {
			enum drbd_repl_state *repl_state = peer_device->repl_state;
			enum drbd_disk_state *peer_disk_state = peer_device->disk_state;
			enum drbd_conn_state *cstate = peer_device->connection->cstate;

			/*
			 * Determine whether peer will disable replication due to this transition.
			 *
			 * This matches the condition on the peer below.
			 */
			if (drbd_change_to_inconsistent(disk_state, cstate) ||
					(!repl_is_sync_target(repl_state[OLD]) &&
					 repl_is_sync_target(repl_state[NEW])))
				peer_device->peer_replication[NEW] =
					test_bit(PEER_REPLICATION_NEXT, peer_device->flags);

			/*
			 * Decide whether to disable replication when the peer
			 * transitions to Inconsistent. Only consider the disk
			 * state when we are Connected because we want to wait
			 * until we know whether replication should be enabled
			 * on the next transition to Inconsistent. This is
			 * communicated with the P_ENABLE_REPLICATION_NEXT
			 * packet.
			 *
			 * Also re-evaluate whether to disable replication when
			 * we become SyncSource, even when the peer's disk was
			 * already Inconsistent. This is relevant when
			 * switching between Ahead-Behind+Inconsistent and
			 * SyncSource-SyncTarget.
			 *
			 * This matches the condition on the peer above.
			 */
			if (drbd_change_to_inconsistent(peer_disk_state, cstate) ||
					(!repl_is_sync_source(repl_state[OLD]) &&
					 repl_is_sync_source(repl_state[NEW])))
				peer_device->replication[NEW] =
					test_bit(REPLICATION_NEXT, peer_device->flags);

			/*
			 * Not strictly necessary, since "replication" is only
			 * considered when the peer disk is Inconsistent, but
			 * it makes the logs clearer.
			 */
			if (peer_disk_state[OLD] == D_INCONSISTENT &&
					peer_disk_state[NEW] != D_INCONSISTENT)
				peer_device->replication[NEW] = true;
		}

		/* Always track the real quorum (so reconciliation can use it);
		 * enforce it via have_quorum unless quorum is disabled.
		 */
		device->quorum[NEW] = calc_quorum(device, NULL);
		if (resource->res_opts.quorum != QOU_OFF) {
			device->have_quorum[NEW] = device->quorum[NEW];
		} else {
			device->have_quorum[NEW] = true;
			if (device->quorum[OLD] && !device->quorum[NEW])
				drbd_info(device, "Would have lost quorum (not enforced, quorum disabled)\n");
		}

		if (!device->have_quorum[NEW] && disk_state[NEW] == D_UP_TO_DATE &&
		    test_bit(RESTORE_QUORUM, &device->flags)) {
			device->have_quorum[NEW] = true;
			set_bit(RESTORING_QUORUM, &device->flags);
		}

		if (!device->have_quorum[NEW])
			resource_has_quorum = false;

		/* Suspend IO if we have no accessible data available.
		 * Policy may be extended later to be able to suspend
		 * if redundancy falls below a certain level. */
		if (role[NEW] == R_PRIMARY && !drbd_data_accessible(device, NEW)) {
			volumes_have_data_access = false;
			if (role[OLD] != R_PRIMARY || drbd_data_accessible(device, OLD))
				volume_lost_data_access = true;
		}
		if (role[NEW] == R_PRIMARY && !drbd_data_accessible(device, OLD) &&
		    drbd_data_accessible(device, NEW))
			volume_gained_data_access = true;

		if (lost_connection && disk_state[NEW] == D_NEGOTIATING)
			disk_state[NEW] = /* ldev_safe: disk_state */ disk_state_from_md(device);

		if (maybe_crashed_primary && !connected_primaries &&
		    disk_state[NEW] == D_UP_TO_DATE && role[NOW] == R_SECONDARY &&
		    !sole_authority_after_incapable_primary_loss(device))
			disk_state[NEW] = D_CONSISTENT;
	}
	rcu_read_unlock();

	if (volumes_have_data_access) {
		/* A Primary regaining data access while a member exists that we
		 * cannot reach directly must outdate that far-away member before
		 * resuming I/O: otherwise a diskless Primary's queued writes reach
		 * only the close peer and silently diverge the far-away one.  Hold
		 * the resume (keep susp_nod) until the primary-resume 2PC has
		 * outdated the far-away member(s) and released the hold.
		 */
		if (volume_gained_data_access &&
		    resource->res_opts.on_no_data == OND_SUSPEND_IO &&
		    (resource->members & ~(directly_connected_nodes(resource, NEW) |
					   NODE_MASK(resource->res_opts.node_id))))
			resource->resume_held_for_outdate[NEW] = true;

		resource->susp_nod[NEW] = resource->resume_held_for_outdate[NEW];
	}
	if (volume_lost_data_access && resource->res_opts.on_no_data == OND_SUSPEND_IO)
		resource->susp_nod[NEW] = true;

	/* Clearing the susp-uuid bridge must not resume into inaccessibility:
	 * the bridged bump attempt may have been REFUSED (the
	 * unconfirmed-generation deferral), leaving no follow-up state
	 * change.  The edge conditions above cannot catch that (access was
	 * lost in an earlier state change, and after a demote no volume is
	 * Primary here), so on the falling edge of susp_uuid re-evaluate
	 * data accessibility at the level.
	 */
	if (resource->susp_uuid[OLD] && !resource->susp_uuid[NEW] &&
	    resource->res_opts.on_no_data == OND_SUSPEND_IO) {
		idr_for_each_entry(&resource->devices, device, vnr) {
			if (!drbd_data_accessible(device, NEW)) {
				resource->susp_nod[NEW] = true;
				break;
			}
		}
	}

	resource->susp_quorum[NEW] =
		resource->res_opts.on_no_quorum == ONQ_SUSPEND_IO ? !resource_has_quorum : false;

	if (!resource->susp_uuid[OLD] &&
	    resource_is_suspended(resource, OLD) && !resource_is_suspended(resource, NEW)) {
		idr_for_each_entry(&resource->devices, device, vnr) {
			if (drbd_gen_obligation_outstanding(device)) {
				resource->susp_uuid[NEW] = true;
				break;
			}
		}
	}

	if (role[OLD] == R_PRIMARY && role[NEW] == R_SECONDARY &&
	    (resource->state_change_flags & CS_FS_IGN_OPENERS)) {
		int rw_count, ro_count;

		drbd_open_counts(resource, &rw_count, &ro_count);
		if (rw_count)
			resource->fail_io[NEW] = true;
	}
}

void drbd_resume_al(struct drbd_device *device)
{
	if (test_and_clear_bit(AL_SUSPENDED, &device->flags))
		drbd_info(device, "Resumed AL updates\n");
}

static bool drbd_need_twopc_after_lost_peer(struct drbd_connection *connection)
{
	enum drbd_conn_state *cstate = connection->cstate;

	/* Is the state change a disconnect? */
	if (!(cstate[OLD] == C_CONNECTED && cstate[NEW] < C_CONNECTED))
		return false;

	/*
	 * The peer did not provide reachable_nodes when disconnecting, so
	 * trigger a twopc ourselves.
	 */
	if (!(connection->agreed_features & DRBD_FF_2PC_V2))
		return true;

	/* Trigger a twopc if it was a non-graceful disconnect. */
	return cstate[NEW] != C_TEAR_DOWN;
}

static void drbd_schedule_empty_twopc(struct drbd_resource *resource)
{
	kref_get(&resource->kref);
	kref_debug_get(&resource->kref_debug, 11);
	if (!schedule_work(&resource->empty_twopc)) {
		kref_debug_put(&resource->kref_debug, 11);
		kref_put(&resource->kref, drbd_destroy_resource);
	}
}

static void drbd_schedule_resume_twopc(struct drbd_resource *resource)
{
	kref_get(&resource->kref);
	kref_debug_get(&resource->kref_debug, 11);
	if (!schedule_work(&resource->resume_twopc)) {
		kref_debug_put(&resource->kref_debug, 11);
		kref_put(&resource->kref, drbd_destroy_resource);
	}
}

/* Re-arm the return to UpToDate once no reconcile is owed.  The empty twopc
 * re-checks the hold per device at commit, so it no-ops while still gated and
 * the next clear re-arms.
 */
void drbd_reconcile_settled_try_up_to_date(struct drbd_resource *resource)
{
	struct drbd_device *device;
	bool any_consistent = false;
	bool still_pending = false;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		if (device->disk_state[NOW] == D_CONSISTENT)
			any_consistent = true;
		if (reconcile_hold_active(device)) {
			still_pending = true;
			break;
		}
	}
	rcu_read_unlock();

	if (any_consistent && !still_pending) {
		set_bit(TRY_BECOME_UP_TO_DATE_PENDING, &resource->flags);
		drbd_schedule_empty_twopc(resource);
	}
}

/*
 * We cache a node mask of the online members of the cluster. It might
 * be off because a node is still marked as online immediately after
 * it crashes. That means it might have an online mark for an already
 * offline node. On the other hand, we guarantee that it never has
 * a zero for an online node.
 */
static void update_members(struct drbd_resource *resource)
{
	enum chg_state_flags flags = resource->state_change_flags;
	struct twopc_reply *reply = &resource->twopc_reply;
	const int my_node_id = resource->res_opts.node_id;
	struct drbd_connection *connection;

	/* in case we initiated 2PC we know the reachable nodes */
	if (flags & CS_TWOPC && reply->initiator_node_id == my_node_id) {
		resource->members = reply->reachable_nodes;
		return;
	}

	/* In case I am 2PC target of a connect or non-graceful disconnect */
	for_each_connection(connection, resource) {
		enum drbd_conn_state *cstate = connection->cstate;
		const u64 peer_node_mask = NODE_MASK(connection->peer_node_id);

		/* add a fresh connection to the members */
		if (cstate[OLD] < C_CONNECTED && cstate[NEW] == C_CONNECTED)
			resource->members |= peer_node_mask;

		/* Connection to peer lost. Check if we should remove it from the members */
		if (drbd_need_twopc_after_lost_peer(connection) &&
				resource->members & peer_node_mask)
			drbd_schedule_empty_twopc(resource);
	}
}

static bool drbd_any_peer_device_up_to_date(struct drbd_connection *connection,
					     enum which_state which)
{
	int vnr;
	struct drbd_peer_device *peer_device;

	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		if (peer_device->disk_state[which] == D_UP_TO_DATE)
			return true;
	}

	return false;
}

/* Whether replication is enabled on all peers for this device */
bool drbd_all_peer_replication(struct drbd_device *device, enum which_state which)
{
	struct drbd_peer_device *peer_device;
	bool all_peer_replication = true;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (!peer_device->peer_replication[which])
			all_peer_replication = false;
	}
	rcu_read_unlock();

	return all_peer_replication;
}

/* As drbd_all_peer_replication() but takes a state change object */
static bool drbd_all_peer_replication_change(struct drbd_state_change *state_change, int n_device,
		enum which_state which)
{
	int n_connection;

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_peer_device_state_change *peer_device_state_change =
			&state_change->peer_devices[
				n_device * state_change->n_connections + n_connection];

		if (!peer_device_state_change->peer_replication[which])
			return false;
	}

	return true;
}

/* Mark which acks the current flush round waits for. */
static void arm_flush_masks(struct drbd_resource *resource, enum which_state which)
{
	struct drbd_connection *flush_connection;
	struct drbd_connection *up_to_date_connection;

	for_each_connection(flush_connection, resource) {
		flush_connection->pending_flush_mask = 0;

		if (flush_connection->cstate[which] != C_CONNECTED)
			continue;

		if (flush_connection->agreed_pro_version < 123)
			continue;

		/*
		 * A Secondary owes only its own answer. It shows that the
		 * peer saw the P_ENABLE_REPLICATION sent ahead of the flush,
		 * so a later promotion replicates to us. Its other peers may
		 * not be connected to it, so their answers may never come.
		 */
		if (flush_connection->peer_role[which] != R_PRIMARY) {
			flush_connection->pending_flush_mask =
				NODE_MASK(flush_connection->peer_node_id);
			continue;
		}

		/*
		 * A Primary's own answer, diskless or not, shows it processed
		 * our state: none of its later writes misses us.
		 */
		flush_connection->pending_flush_mask =
			NODE_MASK(flush_connection->peer_node_id);

		for_each_connection(up_to_date_connection, resource) {
			u64 up_to_date_mask = NODE_MASK(up_to_date_connection->peer_node_id);

			if (!drbd_any_peer_device_up_to_date(up_to_date_connection, which))
				continue;

			if (up_to_date_connection->agreed_pro_version < 123)
				continue;

			flush_connection->pending_flush_mask |= up_to_date_mask;
		}
	}
}

static void drbd_determine_flush_pending(struct drbd_resource *resource)
{
	struct drbd_device *device;
	struct drbd_connection *flush_connection;
	struct drbd_connection *up_to_date_connection;
	int vnr;
	bool send_flush_requests = false;

	/* Clear any bits if we no longer expect or require a flush ack */
	spin_lock(&resource->initiator_flush_lock);
	for_each_connection(flush_connection, resource) {
		u64 *pending_flush_mask = &flush_connection->pending_flush_mask;

		/*
		 * Clear bits if we no longer expect or require a flush ack due
		 * to loss of connection to the flushed peer.
		 */
		if (flush_connection->cstate[NEW] != C_CONNECTED) {
			if (*pending_flush_mask)
				*pending_flush_mask = 0;
			continue;
		}

		/*
		 * Clear bits if we no longer expect or require a flush ack
		 * because the peer that was UpToDate is no longer UpToDate.
		 * For instance, if we lose the connection to that peer.
		 */
		for_each_connection(up_to_date_connection, resource) {
			u64 up_to_date_mask = NODE_MASK(up_to_date_connection->peer_node_id);

			if (up_to_date_connection == flush_connection ||
			    drbd_any_peer_device_up_to_date(up_to_date_connection, NEW))
				continue;

			if (*pending_flush_mask & up_to_date_mask)
				*pending_flush_mask &= ~up_to_date_mask;
		}
	}
	spin_unlock(&resource->initiator_flush_lock);

	/* Check if we need a new flush */
	idr_for_each_entry(&resource->devices, device, vnr) {
		struct drbd_peer_device *peer_device;

		for_each_peer_device(peer_device, device) {
			if (!(is_sync_target_state(peer_device, NOW) &&
					drbd_all_peer_replication(device, NOW)) &&
					is_sync_target_state(peer_device, NEW) &&
					drbd_all_peer_replication(device, NEW))
				send_flush_requests = true;
		}
	}

	if (!send_flush_requests)
		return;

	/* We need a new flush. Mark which acks we are waiting for. */
	spin_lock(&resource->initiator_flush_lock);
	resource->current_flush_sequence++;
	arm_flush_masks(resource, NEW);
	spin_unlock(&resource->initiator_flush_lock);
}

/*
 * A connect between a Primary and another peer committed before that
 * Primary answered our flush round for itself. Writes it sent the peer on
 * the new connection may predate its flush point, and an answer the peer
 * gave on its behalf does not cover them: start a new round.
 */
static void drbd_restart_flush_round(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	struct drbd_device *device;
	bool sync_target = false;
	u64 flush_sequence, im;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		struct drbd_peer_device *peer_device;

		for_each_peer_device_rcu(peer_device, device)
			sync_target |= is_sync_target_state(peer_device, NOW);
	}
	rcu_read_unlock();
	if (!sync_target)
		return;

	read_lock_irq(&resource->state_rwlock);
	spin_lock(&resource->initiator_flush_lock);
	flush_sequence = ++resource->current_flush_sequence;
	arm_flush_masks(resource, NOW);
	spin_unlock(&resource->initiator_flush_lock);
	read_unlock_irq(&resource->state_rwlock);

	drbd_info(resource, "Restarting flush round %llu after a connect of a Primary\n",
		  (unsigned long long)flush_sequence);
	for_each_connection_ref(connection, im, resource) {
		if (connection->cstate[NOW] == C_CONNECTED &&
		    connection->agreed_pro_version >= 123)
			drbd_send_flush_requests(connection, flush_sequence);
	}
}

void drbd_flush_connect_prepared(struct drbd_resource *resource, int node_a, int node_b)
{
	int node_ids[] = { node_a, node_b };
	int i;

	spin_lock_irq(&resource->initiator_flush_lock);
	resource->flush_connect_nodes = 0;
	resource->flush_connect_sequence = resource->current_flush_sequence;
	resource->flush_connect_own_missing = false;
	rcu_read_lock();
	for (i = 0; i < ARRAY_SIZE(node_ids); i++) {
		struct drbd_connection *connection;

		connection = drbd_connection_by_node_id(resource, node_ids[i]);
		if (!connection || connection->agreed_pro_version < 123 ||
		    connection->peer_role[NOW] != R_PRIMARY)
			continue;
		resource->flush_connect_nodes |= NODE_MASK(node_ids[i]);
		if (connection->pending_flush_mask & NODE_MASK(node_ids[i]))
			resource->flush_connect_own_missing = true;
	}
	rcu_read_unlock();
	spin_unlock_irq(&resource->initiator_flush_lock);
}

static bool flush_connect_clear(struct drbd_resource *resource)
{
	bool needs_restart;

	spin_lock_irq(&resource->initiator_flush_lock);
	needs_restart = drbd_flush_connect_needs_restart(resource);
	resource->flush_connect_nodes = 0;
	spin_unlock_irq(&resource->initiator_flush_lock);

	return needs_restart;
}

void drbd_flush_connect_committed(struct drbd_resource *resource)
{
	if (flush_connect_clear(resource))
		drbd_restart_flush_round(resource);
}

static void set_ov_position(struct drbd_peer_device *peer_device,
			    enum drbd_repl_state repl_state)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_bitmap *bm = device->bitmap;

	if (peer_device->connection->agreed_pro_version < 90)
		peer_device->ov_start_sector = 0;
	peer_device->rs_total = drbd_bm_bits(device);
	peer_device->ov_position = 0;
	if (repl_state == L_VERIFY_T) {
		/* starting online verify from an arbitrary position
		 * does not fit well into the existing protocol.
		 * on L_VERIFY_T, we initialize ov_left and friends
		 * implicitly in receive_common_data_request once the
		 * first P_OV_REQUEST is received */
		peer_device->ov_start_sector = ~(sector_t)0;
	} else {
		unsigned long bit = bm_sect_to_bit(bm, peer_device->ov_start_sector);

		if (bit >= peer_device->rs_total) {
			peer_device->ov_start_sector =
				bm_bit_to_sect(bm, peer_device->rs_total - 1);
			peer_device->rs_total = 1;
		} else
			peer_device->rs_total -= bit;
		peer_device->ov_position = peer_device->ov_start_sector;
	}
	atomic64_set(&peer_device->ov_left, peer_device->rs_total);
	peer_device->ov_skipped = 0;
}

static void initialize_resync_progress_marks(struct drbd_peer_device *peer_device)
{
	unsigned long tw = drbd_bm_total_weight(peer_device);
	unsigned long now = jiffies;
	int i;

	peer_device->rs_last_progress_report_ts = now;
	for (i = 0; i < DRBD_SYNC_MARKS; i++) {
		peer_device->rs_mark_left[i] = tw;
		peer_device->rs_mark_time[i] = now;
	}
}

static void initialize_resync(struct drbd_peer_device *peer_device)
{
	unsigned long tw = drbd_bm_total_weight(peer_device);
	unsigned long now = jiffies;

	peer_device->last_in_sync_end = 0;
	peer_device->resync_next_bit = 0;
	peer_device->last_resync_pass_bits = tw;
	peer_device->rs_failed = 0;
	peer_device->rs_paused = 0;
	peer_device->rs_same_csum = 0;
	peer_device->rs_total = tw;
	peer_device->rs_start = now;
	peer_device->rs_last_writeout = now;
	initialize_resync_progress_marks(peer_device);
	drbd_rs_controller_reset(peer_device);
}

/* Is there a primary with access to up to date data known */
static bool primary_and_data_present(struct drbd_device *device)
{
	bool up_to_date_data = device->disk_state[NEW] == D_UP_TO_DATE;
	struct drbd_resource *resource = device->resource;
	bool primary = resource->role[NEW] == R_PRIMARY;
	bool readable_peer_data = false, peer_data = false;
	struct drbd_peer_device *peer_device;
	bool remote_primary = false;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		struct drbd_connection *connection = peer_device->connection;
		struct drbd_net_conf *nc;

		/* Do not consider the peer if we are disconnecting. */
		if (resource->remote_state_change &&
				drbd_twopc_between_peer_and_me(connection) &&
				resource->twopc_reply.is_disconnect)
			continue;

		if (connection->peer_role[NEW] == R_PRIMARY)
			primary = remote_primary = true;

		if (peer_device->disk_state[NEW] != D_UP_TO_DATE)
			continue;

		peer_data = true;
		nc = rcu_dereference(connection->transport.net_conf);
		if (!nc || nc->allow_remote_read)
			readable_peer_data = true;
	}
	rcu_read_unlock();

	/*
	 * A remote primary writes on data it can reach itself. If this node is
	 * the only primary, only peer data it may read keeps the cluster going.
	 */
	up_to_date_data |= remote_primary ? peer_data : readable_peer_data;

	return primary && up_to_date_data;
}

static bool extra_ldev_ref_for_after_state_chg(enum drbd_disk_state *disk_state)
{
	return (disk_state[OLD] != D_FAILED && disk_state[NEW] == D_FAILED) ||
	       (disk_state[OLD] != D_DETACHING && disk_state[NEW] == D_DETACHING) ||
	       (disk_state[OLD] != D_DISKLESS && disk_state[NEW] == D_DISKLESS);
}

static bool has_starting_resyncs(struct drbd_connection *connection)
{
	struct drbd_peer_device *peer_device;
	int vnr;

	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		if (peer_device->repl_state[NEW] > L_ESTABLISHED)
			return true;
	}
	return false;
}

static bool should_try_become_up_to_date(struct drbd_device *device, enum drbd_disk_state *disk_state,
		enum which_state which)
{
	return disk_state[OLD] == D_UP_TO_DATE && disk_state[NEW] == D_CONSISTENT &&
			may_return_to_up_to_date(device, which);
}

/* Set or clear a bit atomically; return true if it changed. */
static bool test_and_assign_bit(int nr, unsigned long *addr, bool value)
{
	return value ? !test_and_set_bit(nr, addr) : test_and_clear_bit(nr, addr);
}

/* Bring the peer's meta-data flags in line with the new state. */
static void update_peer_md_flags(struct drbd_peer_device *peer_device, enum which_state which)
{
	struct drbd_device *device = peer_device->device;
	unsigned long *mdf = &device->ldev->md.peers[peer_device->node_id].flags;
	enum drbd_disk_state pdsk = peer_device->disk_state[which];
	bool changed;

	changed = test_and_assign_bit(__MDF_PEER_CONNECTED, mdf,
			peer_device->repl_state[which] > L_OFF);
	if (!peer_outdated_unconfirmed(peer_device, which))
		changed |= test_and_assign_bit(__MDF_PEER_OUTDATED, mdf,
				pdsk >= D_INCONSISTENT && pdsk <= D_OUTDATED);
	changed |= test_and_assign_bit(__MDF_PEER_FENCING, mdf,
			peer_device->connection->fencing_policy != FP_DONT_CARE);

	/* Do NOT clear MDF_PEER_DEVICE_SEEN whenever the peer disk is gone. We
	 * want to be able to refuse a resize beyond "last agreed" size, even if
	 * the peer is currently detached.
	 */
	if (pdsk >= D_INCONSISTENT && pdsk != D_UNKNOWN)
		changed |= !test_and_set_bit(__MDF_PEER_DEVICE_SEEN, mdf);
	else if (pdsk == D_DISKLESS && !want_bitmap(peer_device))
		changed |= test_and_clear_bit(__MDF_PEER_DEVICE_SEEN, mdf);

	if (changed)
		drbd_md_mark_dirty(device);
}

/* Persist the MDF_PEER_OUTDATED that peer_outdated_unconfirmed() held back */
void drbd_peer_reports_sync_target(struct drbd_peer_device *peer_device)
{
	struct drbd_resource *resource = peer_device->device->resource;

	if (!peer_is_sync_target(READ_ONCE(peer_device->last_repl_state)))
		return;
	if (!get_ldev(peer_device->device))
		return;
	read_lock_irq(&resource->state_rwlock);
	if (peer_device->device->disk_state[NOW] != D_NEGOTIATING &&
	    peer_device->bitmap_index != -1)
		update_peer_md_flags(peer_device, NOW);
	read_unlock_irq(&resource->state_rwlock);
	put_ldev(peer_device->device);
}

/**
 * finish_state_change  -  carry out actions triggered by a state change
 * @resource: DBRD resource.
 * @tag: State change tag to print in status messages.
 *
 * Return: FSC_* actions that ___end_state_change() runs after the commit.
 */
static unsigned int finish_state_change(struct drbd_resource *resource, const char *tag)
{
	unsigned int ret = 0;
	enum drbd_role *role = resource->role;
	struct drbd_device *device;
	struct drbd_connection *connection;
	bool starting_resync = false;
	bool reconciliation_resync_done = false;
	bool start_new_epoch = false;
	bool lost_a_primary_peer = false;
	bool some_peer_is_primary = false;
	bool some_peer_request_in_flight = false;
	bool resource_suspended[2];
	bool unfreeze_io = false;
	int vnr;

	print_state_change(resource, "", tag);

	resource_suspended[OLD] = resource_is_suspended(resource, OLD);
	resource_suspended[NEW] = resource_is_suspended(resource, NEW);

	idr_for_each_entry(&resource->devices, device, vnr) {
		bool *have_quorum = device->have_quorum;
		struct drbd_peer_device *peer_device;

		for_each_peer_device(peer_device, device) {
			struct drbd_connection *connection = peer_device->connection;
			bool did, should;

			did = drbd_should_do_remote(peer_device, NOW);
			should = drbd_should_do_remote(peer_device, NEW);

			if (!did && should) {
				/* Since "did" is false, the request with this
				 * dagtag and prior requests were not be marked
				 * to be sent to this peer. Hence this will not
				 * send a dagtag packet before the
				 * corresponding data packet.
				 *
				 * It is possible that this peer does not
				 * actually have the data corresponding to this
				 * dagtag. However in that case, the disk state
				 * of that peer will not be D_UP_TO_DATE, so it
				 * not be relevant what dagtag we have sent it. */
				connection->send_dagtag = resource->dagtag_sector;
				drbd_queue_work_if_unqueued(
						&connection->sender_work,
						&connection->send_dagtag_work);
			}

			if (did != should)
				start_new_epoch = true;

			if (peer_device->repl_state[OLD] != L_WF_BITMAP_S &&
					peer_device->repl_state[NEW] == L_WF_BITMAP_S)
				clear_bit(B_RS_H_DONE, peer_device->flags);

			if (peer_device->repl_state[OLD] != L_WF_BITMAP_T &&
					peer_device->repl_state[NEW] == L_WF_BITMAP_T) {
				clear_bit(B_RS_H_DONE, peer_device->flags);
				if (test_bit(WF_BITMAP_T_WATCHED, peer_device->flags)) {
					peer_device->wf_bitmap_t_since = jiffies;
					mod_timer(&peer_device->wf_bitmap_t_timer,
						  jiffies + drbd_wf_bitmap_t_timeout(connection));
				}
			}
			if (peer_device->repl_state[NEW] != L_WF_BITMAP_T)
				clear_bit(WF_BITMAP_T_WATCHED, peer_device->flags);

			if (!is_sync_state(peer_device, NOW) &&
			    is_sync_state(peer_device, NEW)) {
				clear_bit(RS_DONE, peer_device->flags);
				clear_bit(B_RS_H_DONE, peer_device->flags);
				clear_bit(SYNC_TARGET_TO_BEHIND, peer_device->flags);
			}
		}

		if (role[NEW] == R_PRIMARY && !have_quorum[NEW])
			set_bit(PRIMARY_LOST_QUORUM, &device->flags);
	}
	if (start_new_epoch)
		start_new_tl_epoch(resource);

	spin_lock(&resource->peer_ack_lock);
	if (role[OLD] == R_PRIMARY && role[NEW] == R_SECONDARY && resource->peer_ack_req) {
		resource->last_peer_acked_dagtag = resource->peer_ack_req->dagtag_sector;
		drbd_queue_peer_ack(resource, resource->peer_ack_req);
		resource->peer_ack_req = NULL;
	}
	spin_unlock(&resource->peer_ack_lock);

	drbd_determine_flush_pending(resource);

	if (!resource->fail_io[OLD] && resource->fail_io[NEW])
		drbd_warn(resource, "Failing IOs\n");

	for_each_connection(connection, resource) {
		enum drbd_role *peer_role = connection->peer_role;
		enum drbd_conn_state *cstate = connection->cstate;

		if (peer_role[NEW] == R_PRIMARY)
			some_peer_is_primary = true;

		switch (cstate[NEW]) {
		case C_CONNECTED:
			if (atomic_read(&connection->active_ee_cnt)
					|| atomic_read(&connection->done_ee_cnt))
				some_peer_request_in_flight = true;
			break;
		case C_STANDALONE:
		case C_UNCONNECTED:
		case C_CONNECTING:
			/* maybe others are safe as well? which ones? */
			break;
		default:
			/* if we just disconnected, there may still be some request in flight. */
			some_peer_request_in_flight = true;
		}

		if (some_peer_is_primary && some_peer_request_in_flight)
			break;
	}

	idr_for_each_entry(&resource->devices, device, vnr) {
		struct drbd_peer_device *peer_device;
		enum drbd_disk_state *disk_state = device->disk_state;
		u16 gen_obl_reasons = 0;

		if (test_bit(RESTORING_QUORUM, &device->flags) &&
		    !device->have_quorum[OLD] && device->have_quorum[NEW]) {
			clear_bit(RESTORING_QUORUM, &device->flags);
			drbd_info(resource, "Restored quorum from before reboot\n");
		}

		if (test_bit(RESTORE_QUORUM, &device->flags) &&
		    (device->have_quorum[NEW] || disk_state[NEW] < D_UP_TO_DATE))
			clear_bit(RESTORE_QUORUM, &device->flags);

		/* if we are going -> D_FAILED or D_DISKLESS, grab one extra reference
		 * on the ldev here, to be sure the transition -> D_DISKLESS resp.
		 * drbd_ldev_destroy() won't happen before our corresponding
		 * w_after_state_change works run, where we put_ldev again. */
		if (extra_ldev_ref_for_after_state_chg(disk_state))
			atomic_inc(&device->local_cnt);

		if (disk_state[OLD] != D_DISKLESS && disk_state[NEW] == D_DISKLESS) {
			/* who knows if we are ever going to be attached again,
			 * and whether that will be the same device, or a newly
			 * initialized one. */
			for_each_peer_device(peer_device, device)
				peer_device->bitmap_index = -1;
		}

		/* ldev_safe: transitioning from D_ATTACHING, ldev just established */
		if (disk_state[OLD] == D_ATTACHING && disk_state[NEW] >= D_NEGOTIATING)
			drbd_info(device, "attached to current UUID: %016llX\n", device->ldev->md.current_uuid);

		for_each_peer_device(peer_device, device) {
			enum drbd_repl_state *repl_state = peer_device->repl_state;
			enum drbd_disk_state *peer_disk_state = peer_device->disk_state;
			struct drbd_connection *connection = peer_device->connection;
			enum drbd_role *peer_role = connection->peer_role;

			if (repl_state[OLD] <= L_ESTABLISHED && repl_state[NEW] == L_WF_BITMAP_S)
				starting_resync = true;

			if (peer_disk_state[OLD] < D_NEGOTIATING &&
			    peer_disk_state[NEW] == D_NEGOTIATING)
				set_bit(SEND_UUIDS_PEER_ATTACH, peer_device->flags);

			if ((disk_state[OLD] != D_UP_TO_DATE || peer_disk_state[OLD] != D_UP_TO_DATE) &&
			    (disk_state[NEW] == D_UP_TO_DATE && peer_disk_state[NEW] == D_UP_TO_DATE)) {
				clear_bit(CRASHED_PRIMARY, &device->flags);
				if (test_bit(UUIDS_RECEIVED, peer_device->flags))
					peer_device->uuid_flags &= ~((u64)UUID_FLAG_CRASHED_PRIMARY);
			}

			/* Aborted verify run, or we reached the stop sector.
			 * Log the last position, unless end-of-device. */
			if ((repl_state[OLD] == L_VERIFY_S || repl_state[OLD] == L_VERIFY_T) &&
			    repl_state[NEW] <= L_ESTABLISHED) {
				/* ldev_safe: repl_state[OLD] */
				struct drbd_bitmap *bm = device->bitmap;
				unsigned long ov_left = atomic64_read(&peer_device->ov_left);

				/* ldev_safe: repl_state[OLD] */
				peer_device->ov_start_sector =
					bm_bit_to_sect(bm, drbd_bm_bits(device) - ov_left);
				if (ov_left)
					drbd_info(peer_device, "Online Verify reached sector %llu\n",
						  (unsigned long long)peer_device->ov_start_sector);
			}

			if ((repl_state[OLD] == L_PAUSED_SYNC_T || repl_state[OLD] == L_PAUSED_SYNC_S) &&
			    (repl_state[NEW] == L_SYNC_TARGET  || repl_state[NEW] == L_SYNC_SOURCE)) {
				drbd_info(peer_device, "Syncer continues.\n");
				peer_device->rs_paused += (long)jiffies
						  -(long)peer_device->rs_mark_time[peer_device->rs_last_mark];
				initialize_resync_progress_marks(peer_device);
				peer_device->resync_next_bit = 0;
			}

			if ((repl_state[OLD] == L_SYNC_TARGET  || repl_state[OLD] == L_SYNC_SOURCE) &&
			    (repl_state[NEW] == L_PAUSED_SYNC_T || repl_state[NEW] == L_PAUSED_SYNC_S)) {
				drbd_info(peer_device, "Resync suspended\n");
				peer_device->rs_mark_time[peer_device->rs_last_mark] = jiffies;
			}


			if (!repl_defers_current_uuid(repl_state[OLD]) &&
			    repl_defers_current_uuid(repl_state[NEW]))
				peer_device->deferral_period++;

			if (repl_state[OLD] > L_ESTABLISHED && repl_state[NEW] <= L_ESTABLISHED) {
				clear_bit(RECONCILE_UNSTABLE_TARGET, peer_device->flags);
				if (test_and_clear_bit(RECONCILIATION_RESYNC, peer_device->flags))
					reconciliation_resync_done = true;
				/* dagtag sender as reconcile target: it must receive the
				 * data first, so discharge on resync end (as source it
				 * discharged at SyncSource onset, below).
				 */
				if (test_and_clear_bit(RECONCILE_PENDING, peer_device->flags))
					reconciliation_resync_done = true;
			}

			/* dagtag sender as reconcile source: it is the holder, so
			 * discharge as soon as it starts sourcing -- no need to wait
			 * for the peer to finish catching up.
			 */
			if (!repl_is_sync_source(repl_state[OLD]) &&
			    repl_is_sync_source(repl_state[NEW]) &&
			    test_and_clear_bit(RECONCILE_PENDING, peer_device->flags))
				reconciliation_resync_done = true;

			if (repl_state[OLD] >= L_ESTABLISHED && repl_state[NEW] < L_ESTABLISHED)
				clear_bit(AHEAD_TO_SYNC_SOURCE, peer_device->flags);

			if (repl_state[OLD] == L_ESTABLISHED &&
			    (repl_state[NEW] == L_VERIFY_S || repl_state[NEW] == L_VERIFY_T)) {
				unsigned long now = jiffies;
				int i;

				/* ldev_safe: repl_state[NEW] */
				set_ov_position(peer_device, repl_state[NEW]);
				peer_device->rs_start = now;
				peer_device->ov_last_oos_size = 0;
				peer_device->ov_last_oos_start = 0;
				peer_device->ov_last_skipped_size = 0;
				peer_device->ov_last_skipped_start = 0;
				peer_device->rs_last_writeout = now;
				peer_device->rs_last_progress_report_ts = now;
				for (i = 0; i < DRBD_SYNC_MARKS; i++) {
					peer_device->rs_mark_left[i] = peer_device->rs_total;
					peer_device->rs_mark_time[i] = now;
				}

				drbd_rs_controller_reset(peer_device);
			} else if (!(repl_state[OLD] >= L_SYNC_SOURCE && repl_state[OLD] <= L_PAUSED_SYNC_T) &&
				   (repl_state[NEW] >= L_SYNC_SOURCE && repl_state[NEW] <= L_PAUSED_SYNC_T)) {
				initialize_resync(peer_device);
			}

			if (disk_state[NEW] != D_NEGOTIATING && get_ldev(device)) {
				if (peer_device->bitmap_index != -1)
					update_peer_md_flags(peer_device, NEW);

				/* Peer was forced D_UP_TO_DATE & R_PRIMARY, consider to resync */
				if (disk_state[OLD] == D_INCONSISTENT &&
				    peer_disk_state[OLD] == D_INCONSISTENT && peer_disk_state[NEW] == D_UP_TO_DATE &&
				    peer_role[OLD] == R_SECONDARY && peer_role[NEW] == R_PRIMARY)
					set_bit(CONSIDER_RESYNC, peer_device->flags);

				/* Resume AL writing if we get a connection */
				if (repl_state[OLD] < L_ESTABLISHED && repl_state[NEW] >= L_ESTABLISHED)
					drbd_resume_al(device);
				put_ldev(device);
			}

			if (repl_state[OLD] == L_AHEAD && repl_state[NEW] == L_SYNC_SOURCE) {
				set_bit(SEND_STATE_AFTER_AHEAD, peer_device->flags);
				set_bit(SEND_STATE_AFTER_AHEAD_C, &connection->flags);

				clear_bit(CONN_CONGESTED, &connection->flags);
				wake_up(&connection->sender_work.q_wait);
			}

			/* We start writing locally without replicating the changes,
			 * better start a new data generation */
			if (repl_state[OLD] != L_AHEAD && repl_state[NEW] == L_AHEAD)
				gen_obl_reasons |= GEN_OBL_AHEAD;

			if (lost_contact_to_peer_data(peer_disk_state)) {
				if (role[NEW] == R_PRIMARY &&
				    !test_bit(UNREGISTERED, &device->flags) &&
				    (drbd_data_accessible(device, OLD) ||
				     drbd_data_accessible(device, NEW)))
					gen_obl_reasons |= GEN_OBL_PEER_DATA_LOST;

				if (connection->agreed_pro_version < 110 &&
				    peer_role[NEW] == R_PRIMARY &&
				    disk_state[NEW] >= D_UP_TO_DATE)
					gen_obl_reasons |= GEN_OBL_PRE_110;
			}
			if (peer_returns_diskless(peer_device, peer_disk_state[OLD], peer_disk_state[NEW])) {
				if (role[NEW] == R_PRIMARY && !test_bit(UNREGISTERED, &device->flags) &&
				    disk_state[NEW] == D_UP_TO_DATE)
					gen_obl_reasons |= GEN_OBL_PEER_RETURNED_DISKLESS;
			}

			if (disk_state[OLD] > D_FAILED && disk_state[NEW] == D_FAILED &&
			    role[NEW] == R_PRIMARY && drbd_data_accessible(device, NEW))
				gen_obl_reasons |= GEN_OBL_OWN_DISK_FAILED;

			if (peer_disk_state[NEW] < D_UP_TO_DATE &&
			    test_bit(GOT_NEG_ACK, peer_device->flags))
				clear_bit(GOT_NEG_ACK, peer_device->flags);

			if (repl_state[OLD] > L_ESTABLISHED && repl_state[NEW] <= L_ESTABLISHED)
				clear_bit(SYNC_SRC_CRASHED_PRI, peer_device->flags);

			/* disk_state: CRASHED_PRIMARY changes with it */
			if (peer_role[OLD] != peer_role[NEW] || role[OLD] != role[NEW] ||
			    peer_disk_state[OLD] != peer_disk_state[NEW] ||
			    disk_state[OLD] != disk_state[NEW])
				drbd_update_mdf_al_disabled(device, NEW);
		}

		if (disk_state[OLD] >= D_INCONSISTENT && disk_state[NEW] < D_INCONSISTENT &&
		    role[NEW] == R_PRIMARY && drbd_data_accessible(device, NEW))
			gen_obl_reasons |= GEN_OBL_OWN_DISK_FAILED;

		if (role[OLD] == R_SECONDARY && role[NEW] == R_PRIMARY)
			gen_obl_reasons |= GEN_OBL_PROMOTED;

		if (gen_obl_reasons)
			drbd_gen_obligation_arm(device, gen_obl_reasons);

		if (disk_state[NEW] != D_NEGOTIATING && get_ldev_if_state(device, D_DETACHING)) {
			u32 mdf = device->ldev->md.flags;
			bool graceful_detach = disk_state[NEW] == D_DETACHING && !test_bit(FORCE_DETACH, &device->flags);

			/* For now, always require a drbdmeta apply-al run,
			 * even if that ends up only re-initializing the AL */
			mdf &= ~MDF_AL_CLEAN;
			/* reset some flags to what we know now */
			mdf &= ~MDF_CRASHED_PRIMARY;
			if (test_bit(CRASHED_PRIMARY, &device->flags) ||
			    (role[NEW] == R_PRIMARY && !graceful_detach))
				mdf |= MDF_CRASHED_PRIMARY;
			mdf &= ~MDF_PRIMARY_LOST_QUORUM;
			if (test_bit(PRIMARY_LOST_QUORUM, &device->flags))
				mdf |= MDF_PRIMARY_LOST_QUORUM;
			/* Do not touch MDF_CONSISTENT if we are D_FAILED */
			if (disk_state[NEW] >= D_INCONSISTENT) {
				mdf &= ~(MDF_CONSISTENT | MDF_WAS_UP_TO_DATE);

				if (disk_state[NEW] > D_INCONSISTENT)
					mdf |= MDF_CONSISTENT;
				if (disk_state[NEW] > D_OUTDATED)
					mdf |= MDF_WAS_UP_TO_DATE;
			} else if ((disk_state[NEW] == D_FAILED || disk_state[NEW] == D_DETACHING) &&
				   mdf & MDF_WAS_UP_TO_DATE &&
				   primary_and_data_present(device)) {
				/* There are cases when we still can update meta-data even if disk
				   state is failed.... Clear MDF_WAS_UP_TO_DATE if appropriate */
				mdf &= ~MDF_WAS_UP_TO_DATE;
			}

/*
 * MDF_PRIMARY_IND  IS set: apply activity log after crash
 * MDF_PRIMARY_IND NOT set: do not apply, forget and re-initialize activity log after crash.
 * We want the MDF_PRIMARY_IND set *always* before our backend could possibly
 * be target of write requests, whether we are Secondary or Primary ourselves.
 *
 * We want to avoid to clear that flag just because we lost the connection to a
 * detached Primary, but before all in-flight IO was drained, because we may
 * have some dirty bits not yet persisted.
 *
 * We want it cleared only once we are *certain* that we no longer see any Primary,
 * are not Primary ourselves, AND all previously received WRITE (peer-) requests
 * have been processed, NOTHING is in flight against our backend anymore,
 * AND we have successfully written out any dirty bitmap pages.
 *
 *
 * MDF_PEER_DEVICE_SEEN ... The peer had a backing device at some point
 * MDF_NODE_EXISTS ... We have seen evidence that this node exists in the cluster.
 *   Note: This bit does **not** get set when a new peer/connection is created with
 *   `drbdsetup new-peer ...`.  The bit gets set when we establish a connection
 *   successfully for the first time or we learn via other nodes about the
 *   existence.
 */

			/* set, if someone is/becomes primary */
			if (role[NEW] == R_PRIMARY || some_peer_is_primary)
				mdf |= MDF_PRIMARY_IND;
			/* clear, if */
			else if (/* NO peer requests in flight, AND */
				 !some_peer_request_in_flight &&
				 (graceful_detach ||
				  /* or everyone secondary ... */
				  (role[NEW] == R_SECONDARY && !some_peer_is_primary &&
				   /* ... and not detaching because of IO error. */
				   disk_state[NEW] >= D_INCONSISTENT)))
				mdf &= ~MDF_PRIMARY_IND;

			if (device->have_quorum[NEW])
				mdf |= MDF_HAVE_QUORUM;
			else
				mdf &= ~MDF_HAVE_QUORUM;
			/* apply changed flags to md.flags,
			 * and "schedule" for write-out */
			if (mdf != device->ldev->md.flags ||
			    device->ldev->md.members != resource->members) {
				device->ldev->md.flags = mdf;
				device->ldev->md.members = resource->members;
				drbd_md_mark_dirty(device);
			}
			if (disk_state[OLD] < D_CONSISTENT && disk_state[NEW] >= D_CONSISTENT)
				drbd_uuid_set_exposed(device, device->ldev->md.current_uuid, true);
			put_ldev(device);
		}

		/* remember last attach time so request_timer_fn() won't
		 * kill newly established sessions while we are still trying to thaw
		 * previously frozen IO */
		if ((disk_state[OLD] == D_ATTACHING || disk_state[OLD] == D_NEGOTIATING) &&
		    disk_state[NEW] > D_NEGOTIATING)
			device->last_reattach_jif = jiffies;

		if (!device->have_quorum[OLD] && device->have_quorum[NEW])
			clear_bit(PRIMARY_LOST_QUORUM, &device->flags);

		if (resource_suspended[NEW] &&
		    !(role[OLD] == R_PRIMARY && !drbd_data_accessible(device, OLD)) &&
		     (role[NEW] == R_PRIMARY && !drbd_data_accessible(device, NEW)) &&
		    resource->res_opts.on_no_data == OND_IO_ERROR)
			unfreeze_io = true;

		if (!resource->fail_io[OLD] && resource->fail_io[NEW])
			unfreeze_io = true;

		/* An idle promote/demote round trip creates no data generation,
		 * however many peers were lost in between, so a latent
		 * obligation is void here.  A materialized one is about writes
		 * that already completed and only reaches a demote if its mint
		 * failed: keep it and dispatch a retry.  This runs inside the
		 * state-commit critical section, so it cannot mint itself.
		 */
		if (role[OLD] == R_PRIMARY && role[NEW] == R_SECONDARY) {
			if (!drbd_gen_obligation_materialized(device))
				drbd_gen_obligation_void(device);
			else if (drbd_gen_obligation_mint_start(device))
				drbd_device_post_work(device, MAKE_NEW_CUR_UUID);
		}

		if (should_try_become_up_to_date(device, disk_state, NEW))
			set_bit(TRY_BECOME_UP_TO_DATE_PENDING, &resource->flags);

		if (disk_state[OLD] != D_DISKLESS && disk_state[NEW] == D_DISKLESS)
			clear_bit(FORCE_DETACH, &device->flags);
	}

	for_each_connection(connection, resource) {
		enum drbd_conn_state *cstate = connection->cstate;
		enum drbd_role *peer_role = connection->peer_role;

		/*
		 * If we lose connection to a Primary node then we need to
		 * inform our peers so that we can potentially do a
		 * reconciliation resync. The function conn_disconnect()
		 * informs the peers. So we must set the flag before stopping
		 * the receiver.
		 */
		if (cstate[OLD] == C_CONNECTED && cstate[NEW] < C_CONNECTED &&
				peer_role[OLD] == R_PRIMARY)
			set_bit(NOTIFY_PEERS_LOST_PRIMARY, &connection->flags);

		/* Receiver should clean up itself */
		if (cstate[OLD] != C_DISCONNECTING && cstate[NEW] == C_DISCONNECTING)
			drbd_thread_stop_nowait(&connection->receiver);

		/* Now the receiver finished cleaning up itself, it should die */
		if (cstate[OLD] != C_STANDALONE && cstate[NEW] == C_STANDALONE)
			drbd_thread_stop_nowait(&connection->receiver);

		/* Upon network failure, we need to restart the receiver. */
		if (cstate[OLD] >= C_CONNECTING &&
		    cstate[NEW] <= C_TEAR_DOWN && cstate[NEW] >= C_TIMEOUT)
			drbd_thread_restart_nowait(&connection->receiver);

		/* remember last connect time so request_timer_fn() won't
		 * kill newly established sessions while we are still trying to thaw
		 * previously frozen IO */
		if (cstate[OLD] < C_CONNECTED && cstate[NEW] == C_CONNECTED) {
			connection->last_reconnect_jif = jiffies;
			connection->session_nr++;
		}

		/* A dry run that got this far had no resync handshake to
		 * report on (a diskless side or no volumes); the connection is
		 * a real one now. With protocol < 118 the handshake follows
		 * C_CONNECTED, so the dry run is still pending there.
		 */
		if (cstate[OLD] < C_CONNECTED && cstate[NEW] == C_CONNECTED &&
		    connection->agreed_pro_version >= 118) {
			clear_bit(CONN_DRY_RUN, &connection->flags);
			clear_bit(CONN_DRY_RUN_LOCAL, &connection->flags);
		}

		if (resource_suspended[OLD]) {
			enum drbd_req_event walk_event = -1;

			/* If we resume IO without this connection, then we
			 * need to cancel suspended requests. */
			if ((!resource_suspended[NEW] || unfreeze_io) && cstate[NEW] < C_CONNECTED)
				walk_event = CANCEL_SUSPENDED_IO;
			/* On reconnection when we have been suspended we need
			 * to process suspended requests. If there are resyncs,
			 * that means that it was not a simple disconnect and
			 * reconnect, so we cannot resend. We must cancel
			 * instead. */
			else if (cstate[OLD] < C_CONNECTED && cstate[NEW] == C_CONNECTED)
				walk_event = has_starting_resyncs(connection) ? CANCEL_SUSPENDED_IO : RESEND;

			if (walk_event != -1)
				__tl_walk(resource, connection, &connection->req_not_net_done, walk_event);

			/* The sender finds the requests to resend when it
			 * rescans the transfer log. ___end_state_change() wakes
			 * it for that, once cstate[NOW] says it may send.
			 */
		}

		if (cstate[OLD] == C_CONNECTED && cstate[NEW] < C_CONNECTED)
			set_bit(RECONNECT, &connection->flags);

		if (starting_resync && peer_role[NEW] == R_PRIMARY)
			apply_unacked_peer_requests(connection);

		if (peer_role[OLD] == R_PRIMARY && peer_role[NEW] == R_UNKNOWN)
			lost_a_primary_peer = true;
	}

	if (lost_a_primary_peer) {
		idr_for_each_entry(&resource->devices, device, vnr) {
			struct drbd_peer_device *peer_device;

			for_each_peer_device(peer_device, device) {
				enum drbd_repl_state repl_state = peer_device->repl_state[NEW];

				if (!test_bit(UNSTABLE_RESYNC, peer_device->flags) &&
				    (repl_state == L_SYNC_TARGET || repl_state == L_PAUSED_SYNC_T) &&
				    !(peer_device->uuid_flags & UUID_FLAG_STABLE) &&
				    !drbd_stable_sync_source_present(peer_device, NEW))
					set_bit(UNSTABLE_RESYNC, peer_device->flags);
			}
		}
	}

	if ((resource_suspended[OLD] && !resource_suspended[NEW]) || unfreeze_io)
		ret |= FSC_RESUME_WALK;
	if (resource_suspended[OLD] && !resource_suspended[NEW])
		ret |= FSC_RESTART_SUSPENDED;

	/* reconcile settled: a held-Consistent survivor may return to UpToDate */
	if (reconciliation_resync_done)
		drbd_reconcile_settled_try_up_to_date(resource);

	return ret;
}

static void abw_start_sync(struct drbd_device *device,
			   struct drbd_peer_device *peer_device, int rv)
{
	struct drbd_peer_device *pd;
	enum drbd_state_rv srv;

	if (rv) {
		drbd_err(device, "Writing the bitmap failed not starting resync.\n");
		srv = stable_change_repl_state(peer_device, L_ESTABLISHED, CS_VERBOSE,
					       "start-sync");
		if (srv < SS_SUCCESS)
			drbd_err(peer_device,
				 "Leaving %s failed (%s); disconnect to recover.\n",
				 drbd_repl_str(peer_device->repl_state[NOW]),
				 drbd_set_st_err_str(srv));
		return;
	}

	switch (peer_device->repl_state[NOW]) {
	case L_STARTING_SYNC_T:
		/* Since the number of set bits changed and the other peer_devices are
		   lready in L_PAUSED_SYNC_T state, we need to set rs_total here */
		rcu_read_lock();
		for_each_peer_device_rcu(pd, device)
			initialize_resync(pd);
		rcu_read_unlock();

		if (peer_device->connection->agreed_pro_version < 110) {
			srv = stable_change_repl_state(peer_device, L_WF_SYNC_UUID,
						       CS_VERBOSE, "start-sync");
			if (srv < SS_SUCCESS)
				drbd_err(peer_device, "Not starting resync (%s)\n",
					 drbd_set_st_err_str(srv));
		} else {
			drbd_start_resync(peer_device, L_SYNC_TARGET, "start-sync");
		}
		break;
	case L_STARTING_SYNC_S:
		drbd_start_resync(peer_device, L_SYNC_SOURCE, "start-sync");
		break;
	default:
		break;
	}
}

int drbd_bitmap_io_from_worker(struct drbd_device *device,
		int (*io_fn)(struct drbd_device *, struct drbd_peer_device *),
		char *why, enum bm_flag flags,
		struct drbd_peer_device *peer_device)
{
	int rv;

	D_ASSERT(device, current == device->resource->worker.task);

	if (!device->bitmap)
		return 0;

	/* open coded non-blocking drbd_suspend_io(device); */
	atomic_inc(&device->suspend_cnt);

	if (flags & BM_LOCK_SINGLE_SLOT)
		drbd_bm_slot_lock(peer_device, why, flags);
	else
		drbd_bm_lock(device, why, flags);
	rv = io_fn(device, peer_device);
	if (flags & BM_LOCK_SINGLE_SLOT)
		drbd_bm_slot_unlock(peer_device);
	else
		drbd_bm_unlock(device);

	drbd_resume_io(device);

	return rv;
}

static bool state_change_is_susp_fen(struct drbd_state_change *state_change,
					    enum which_state which)
{
	int n_connection;

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_connection_state_change *connection_state_change =
				&state_change->connections[n_connection];

		if (connection_state_change->susp_fen[which])
			return true;
	}

	return false;
}

static bool state_change_is_susp_quorum(struct drbd_state_change *state_change,
					       enum which_state which)
{
	struct drbd_resource *resource = state_change->resource[0].resource;
	int n_device;

	if (resource->res_opts.on_no_quorum != ONQ_SUSPEND_IO)
		return false;

	for (n_device = 0; n_device < state_change->n_devices; n_device++) {
		struct drbd_device_state_change *device_state_change =
				&state_change->devices[n_device];

		if (!device_state_change->have_quorum[which])
			return true;
	}

	return false;
}

static bool resync_susp_comb_dep_sc(struct drbd_state_change *state_change,
				    unsigned int n_device, int n_connection,
				    enum which_state which)
{
	struct drbd_peer_device_state_change *peer_device_state_change =
		&state_change->peer_devices[n_device * state_change->n_connections + n_connection];
	struct drbd_device_state_change *device_state_change = &state_change->devices[n_device];
	bool resync_susp_dependency = peer_device_state_change->resync_susp_dependency[which];
	bool resync_susp_other_c = peer_device_state_change->resync_susp_other_c[which];
	enum drbd_repl_state repl_state = peer_device_state_change->repl_state[which];
	enum drbd_disk_state disk_state = device_state_change->disk_state[which];

	return resync_susp_dependency || resync_susp_other_c ||
		((repl_state == L_SYNC_SOURCE || repl_state == L_PAUSED_SYNC_S)
		 && disk_state <= D_INCONSISTENT);
}

static union drbd_state state_change_word(struct drbd_state_change *state_change,
					  unsigned int n_device, int n_connection,
					  enum which_state which)
{
	struct drbd_resource_state_change *resource_state_change =
		&state_change->resource[0];
	struct drbd_device_state_change *device_state_change =
		&state_change->devices[n_device];
	union drbd_state state = { {
		.role = R_UNKNOWN,
		.peer = R_UNKNOWN,
		.conn = C_STANDALONE,
		.disk = D_UNKNOWN,
		.pdsk = D_UNKNOWN,
	} };

	state.role = resource_state_change->role[which];
	state.susp = resource_state_change->susp[which] || state_change_is_susp_quorum(state_change, which) ||
		resource_state_change->susp_uuid[which];
	state.susp_nod = resource_state_change->susp_nod[which];
	state.susp_fen = state_change_is_susp_fen(state_change, which);
	state.quorum = device_state_change->have_quorum[which];
	state.disk = device_state_change->disk_state[which];
	if (n_connection != -1) {
		struct drbd_connection_state_change *connection_state_change =
			&state_change->connections[n_connection];
		struct drbd_peer_device_state_change *peer_device_state_change =
			&state_change->peer_devices[n_device * state_change->n_connections + n_connection];

		state.peer = connection_state_change->peer_role[which];
		state.conn = peer_device_state_change->repl_state[which];
		if (state.conn <= L_OFF)
			state.conn = connection_state_change->cstate[which];
		state.pdsk = peer_device_state_change->disk_state[which];
		state.aftr_isp = resync_susp_comb_dep_sc(state_change, n_device, n_connection, which);
		state.peer_isp = peer_device_state_change->resync_susp_peer[which];
		state.user_isp = peer_device_state_change->resync_susp_user[which];
	}
	return state;
}

int notify_resource_state_change(struct sk_buff *skb,
				  unsigned int seq,
				  const struct drbd_nl_dialect *dialect,
				  void *state_change,
				  enum drbd_notification_type type)
{
	struct drbd_resource_state_change *resource_state_change =
		((struct drbd_state_change *)state_change)->resource;
	struct drbd_resource *resource = resource_state_change->resource;
	struct drbd_resource_info resource_info = {
		.res_role = resource_state_change->role[NEW],
		.res_susp = resource_state_change->susp[NEW],
		.res_susp_nod = resource_state_change->susp_nod[NEW],
		.res_susp_fen = state_change_is_susp_fen(state_change, NEW),
		.res_susp_quorum = state_change_is_susp_quorum(state_change, NEW) ||
			resource_state_change->susp_uuid[NEW],
		.res_fail_io = resource_state_change->fail_io[NEW],
#ifdef CONFIG_DRBD_COMPAT_84
		/*
		 * old_res_susp mirrors drbd_get_resource_state()'s own .susp
		 * formula (susp_user || susp_quorum || susp_uuid), evaluated
		 * at OLD instead of NOW/NEW, so the v1 dialect's prev_state
		 * combines the same three reasons into its one wire bit that
		 * new_state's live drbd_pack_state_84() does.
		 */
		.old_res_role = resource_state_change->role[OLD],
		.old_res_susp = resource_state_change->susp[OLD] ||
			state_change_is_susp_quorum(state_change, OLD) ||
			resource_state_change->susp_uuid[OLD],
		.old_res_susp_nod = resource_state_change->susp_nod[OLD],
		.old_res_susp_fen = state_change_is_susp_fen(state_change, OLD),
#endif
	};

	return drbd_notify_resource_state(skb, seq, dialect, resource, &resource_info,
					  NULL, type);
}

int notify_connection_state_change(struct sk_buff *skb,
				    unsigned int seq,
				    const struct drbd_nl_dialect *dialect,
				    void *state_change,
				    enum drbd_notification_type type)
{
	struct drbd_connection_state_change *connection_state_change = state_change;
	struct drbd_connection *connection = connection_state_change->connection;
	struct drbd_connection_info connection_info = {
		.conn_connection_state = connection_state_change->cstate[NEW],
		.conn_role = connection_state_change->peer_role[NEW],
#ifdef CONFIG_DRBD_COMPAT_84
		.old_conn_connection_state = connection_state_change->cstate[OLD],
		.old_conn_role = connection_state_change->peer_role[OLD],
#endif
	};

	return drbd_notify_connection_state(skb, seq, dialect, connection,
					    &connection_info, type);
}

int notify_device_state_change(struct sk_buff *skb,
				unsigned int seq,
				const struct drbd_nl_dialect *dialect,
				void *state_change,
				enum drbd_notification_type type)
{
	struct drbd_device_state_change *device_state_change = state_change;
	struct drbd_device *device = device_state_change->device;
	struct drbd_device_info device_info;

	device_state_change_to_info(&device_info, device_state_change);

	return drbd_notify_device_state(skb, seq, dialect, device, &device_info, type);
}

int notify_peer_device_state_change(struct sk_buff *skb,
				     unsigned int seq,
				     const struct drbd_nl_dialect *dialect,
				     void *state_change,
				     enum drbd_notification_type type)
{
	struct drbd_peer_device_state_change *peer_device_state_change = state_change;
	struct drbd_peer_device *peer_device = peer_device_state_change->peer_device;
	struct drbd_peer_device_info peer_device_info;

	peer_device_state_change_to_info(&peer_device_info, state_change);

	return drbd_notify_peer_device_state(skb, seq, dialect, peer_device,
					     &peer_device_info, type);
}

static void notify_state_change(struct drbd_state_change *state_change)
{
	struct drbd_resource_state_change *resource_state_change = &state_change->resource[0];
	bool resource_state_has_changed;
	unsigned int n_device, n_connection, n_peer_device, n_peer_devices;
	int (*last_func)(struct sk_buff *, unsigned int, const struct drbd_nl_dialect *,
			  void *, enum drbd_notification_type) = NULL;
	void *last_arg = NULL;

#define HAS_CHANGED(state) ((state)[OLD] != (state)[NEW])
#define FINAL_STATE_CHANGE(type) \
	({ if (last_func) \
		last_func(NULL, 0, NULL, last_arg, type); \
	})
#define REMEMBER_STATE_CHANGE(func, arg, type) \
	({ FINAL_STATE_CHANGE(type | NOTIFY_CONTINUES); \
	   last_func = (typeof(last_func))func; \
	   last_arg = arg; \
	 })

	mutex_lock(&notification_mutex);

	resource_state_has_changed =
		HAS_CHANGED(resource_state_change->role) ||
		HAS_CHANGED(resource_state_change->susp) ||
		HAS_CHANGED(resource_state_change->susp_nod) ||
		HAS_CHANGED(resource_state_change->susp_uuid) ||
		state_change_is_susp_fen(state_change, OLD) !=
		state_change_is_susp_fen(state_change, NEW) ||
		state_change_is_susp_quorum(state_change, OLD) !=
		state_change_is_susp_quorum(state_change, NEW) ||
		HAS_CHANGED(resource_state_change->fail_io);

	if (resource_state_has_changed)
		REMEMBER_STATE_CHANGE(notify_resource_state_change,
				      state_change, NOTIFY_CHANGE);

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_connection_state_change *connection_state_change =
				&state_change->connections[n_connection];

		if (HAS_CHANGED(connection_state_change->peer_role) ||
		    HAS_CHANGED(connection_state_change->cstate))
			REMEMBER_STATE_CHANGE(notify_connection_state_change,
					      connection_state_change, NOTIFY_CHANGE);
	}

	for (n_device = 0; n_device < state_change->n_devices; n_device++) {
		struct drbd_device_state_change *device_state_change =
			&state_change->devices[n_device];

		if (HAS_CHANGED(device_state_change->disk_state) ||
		    HAS_CHANGED(device_state_change->have_quorum))
			REMEMBER_STATE_CHANGE(notify_device_state_change,
					      device_state_change, NOTIFY_CHANGE);
	}

	n_peer_devices = state_change->n_devices * state_change->n_connections;
	for (n_peer_device = 0; n_peer_device < n_peer_devices; n_peer_device++) {
		struct drbd_peer_device_state_change *p =
			&state_change->peer_devices[n_peer_device];

		if (HAS_CHANGED(p->disk_state) ||
		    HAS_CHANGED(p->repl_state) ||
		    HAS_CHANGED(p->resync_susp_user) ||
		    HAS_CHANGED(p->resync_susp_peer) ||
		    HAS_CHANGED(p->resync_susp_dependency) ||
		    HAS_CHANGED(p->resync_susp_other_c) ||
		    HAS_CHANGED(p->resync_susp_max_parallel))
			REMEMBER_STATE_CHANGE(notify_peer_device_state_change,
					      p, NOTIFY_CHANGE);
	}

	FINAL_STATE_CHANGE(NOTIFY_CHANGE);
	mutex_unlock(&notification_mutex);

#undef HAS_CHANGED
#undef FINAL_STATE_CHANGE
#undef REMEMBER_STATE_CHANGE
}

static void send_role_to_all_peers(struct drbd_state_change *state_change)
{
	unsigned int n_connection;

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_connection_state_change *connection_state_change =
			&state_change->connections[n_connection];
		struct drbd_connection *connection = connection_state_change->connection;
		enum drbd_conn_state new_cstate = connection_state_change->cstate[NEW];

		if (new_cstate < C_CONNECTED)
			continue;

		if (connection->agreed_pro_version < 110) {
			unsigned int n_device;

			/* Before DRBD 9, the role is a device attribute
			 * instead of a resource attribute. */
			for (n_device = 0; n_device < state_change->n_devices; n_device++) {
				unsigned int n = n_device * state_change->n_connections +
						 n_connection;
				struct drbd_peer_device *peer_device =
					state_change->peer_devices[n].peer_device;
				union drbd_state state =
					state_change_word(state_change, n_device, n_connection, NEW);

				drbd_send_state(peer_device, state);
			}
		} else {
			union drbd_state state = { {
				.role = state_change->resource[0].role[NEW],
			} };

			conn_send_state(connection, state);
		}
	}
}

static void send_new_state_to_all_peer_devices(struct drbd_state_change *state_change, int n_device)
{
	unsigned int n_connection;

	BUG_ON(state_change->n_devices <= n_device);
	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_peer_device_state_change *peer_device_state_change =
			&state_change->peer_devices[n_device * state_change->n_connections + n_connection];
		struct drbd_peer_device *peer_device = peer_device_state_change->peer_device;
		union drbd_state new_state = state_change_word(state_change, n_device, n_connection, NEW);

		if (new_state.conn >= C_CONNECTED)
			drbd_send_state(peer_device, new_state);
	}
}

/* Skip peers that did not finish the initial handshake yet. */
static void send_uuids_to_all_peer_devices(struct drbd_state_change *state_change, int n_device)
{
	int n_connection;

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_peer_device_state_change *peer_device_state_change =
			&state_change->peer_devices[
				n_device * state_change->n_connections + n_connection];

		if (peer_device_state_change->disk_state[NEW] != D_UNKNOWN &&
		    peer_device_state_change->repl_state[NEW] > L_OFF)
			drbd_send_uuids(peer_device_state_change->peer_device, 0, 0);
	}
}

/* This function is supposed to have the same semantics as drbd_device_stable() in drbd_main.c
   A primary is stable since it is authoritative.
   Unstable are neighbors of a primary and resync target nodes.
   Nodes further away from a primary are stable! Do no confuse with "weak".*/
static bool calc_device_stable(struct drbd_state_change *state_change, int n_device, enum which_state which)
{
	int n_connection;

	if (state_change->resource->role[which] == R_PRIMARY)
		return true;

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_connection_state_change *connection_state_change =
			&state_change->connections[n_connection];
		enum drbd_role *peer_role = connection_state_change->peer_role;

		if (peer_role[which] == R_PRIMARY)
			return false;
	}

	return true;
}

static bool calc_resync_target(struct drbd_state_change *state_change, int n_device, enum which_state which)
{
	int n_connection;

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_peer_device_state_change *peer_device_state_change =
			&state_change->peer_devices[n_device * state_change->n_connections + n_connection];
		enum drbd_repl_state *repl_state = peer_device_state_change->repl_state;

		switch (repl_state[which]) {
		case L_WF_BITMAP_T:
		case L_SYNC_TARGET:
		case L_PAUSED_SYNC_T:
			return true;
		default:
			continue;
		}
	}

	return false;
}

/* takes old and new peer disk state */
static bool lost_contact_to_peer_data(enum drbd_disk_state *peer_disk_state)
{
	enum drbd_disk_state os = peer_disk_state[OLD];
	enum drbd_disk_state ns = peer_disk_state[NEW];

	return (os >= D_INCONSISTENT && os != D_UNKNOWN && os != D_OUTDATED)
		&& (ns < D_INCONSISTENT || ns == D_UNKNOWN || ns == D_OUTDATED);
}

static bool peer_returns_diskless(struct drbd_peer_device *peer_device,
				  enum drbd_disk_state os, enum drbd_disk_state ns)
{
	struct drbd_device *device = peer_device->device;
	bool rv = false;

	/* Scenario, starting with normal operation
	 * Connected Primary/Secondary UpToDate/UpToDate
	 * NetworkFailure Primary/Unknown UpToDate/DUnknown (frozen)
	 * ...
	 * Connected Primary/Secondary UpToDate/Diskless (resumed; needs to bump uuid!)
	 */

	if (get_ldev(device)) {
		if (os == D_UNKNOWN && (ns == D_DISKLESS || ns == D_FAILED || ns == D_OUTDATED) &&
		    drbd_bitmap_uuid(peer_device) == 0)
			rv = true;
		put_ldev(device);
	}
	return rv;
}

static void check_may_resume_io_after_fencing(struct drbd_state_change *state_change, int n_connection)
{
	struct drbd_connection_state_change *connection_state_change = &state_change->connections[n_connection];
	struct drbd_resource_state_change *resource_state_change = &state_change->resource[0];
	struct drbd_connection *connection = connection_state_change->connection;
	struct drbd_resource *resource = resource_state_change->resource;
	bool all_peer_disks_outdated = true;
	bool all_peer_disks_connected = true;
	struct drbd_peer_device *peer_device;
	unsigned long irq_flags;
	int vnr, n_device;

	for (n_device = 0; n_device < state_change->n_devices; n_device++) {
		struct drbd_peer_device_state_change *peer_device_state_change =
			&state_change->peer_devices[n_device * state_change->n_connections + n_connection];
		enum drbd_repl_state *repl_state = peer_device_state_change->repl_state;
		enum drbd_disk_state *peer_disk_state = peer_device_state_change->disk_state;

		if (peer_disk_state[NEW] > D_OUTDATED)
			all_peer_disks_outdated = false;
		if (repl_state[NEW] < L_ESTABLISHED)
			all_peer_disks_connected = false;
	}

	/* case1: The outdate peer handler is successful: */
	if (all_peer_disks_outdated) {
		rcu_read_lock();
		idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
			struct drbd_device *device = peer_device->device;
			u64 fenced_node = NODE_MASK(peer_device->node_id);

			kref_get(&device->kref);
			rcu_read_unlock();
			/* gen-rotate reason: DEGRADE (conn lost, peers fenced).
			 * This node resumes as the authority; end_state_change()
			 * below runs the walk that finalizes writes held towards
			 * the fenced peers.
			 */
			drbd_gen_obligation_mint_before_resume(device, fenced_node);
			kref_put(&device->kref, drbd_destroy_device);
			rcu_read_lock();
		}
		rcu_read_unlock();
		begin_state_change(resource, &irq_flags, CS_VERBOSE);
		__change_io_susp_fencing(connection, false);
		end_state_change(resource, &irq_flags, "after-fencing");
	}
	/* case2: The connection was established again: */
	if (all_peer_disks_connected) {
		rcu_read_lock();
		idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
			struct drbd_device *device = peer_device->device;

			/* Every peer is back, so a resend replicates the writes that
			 * were held: the data ends identical to the last generation
			 * boundary and no generation is owed.  That proof holds only
			 * while the obligation is latent -- once a completion decision
			 * made the divergence a fact, no resend heals it, and the
			 * generation is still owed.
			 */
			if (!drbd_gen_obligation_materialized(device))
				drbd_gen_obligation_void(device);
			else if (drbd_gen_obligation_mint_start(device))
				drbd_device_post_work(device, MAKE_NEW_CUR_UUID);
		}
		rcu_read_unlock();
		begin_state_change(resource, &irq_flags, CS_VERBOSE);
		__change_io_susp_fencing(connection, false);
		end_state_change(resource, &irq_flags, "after-fencing");
	}
}

static bool drbd_should_unfence(struct drbd_state_change *state_change, int n_connection)
{
	bool some_peer_was_not_up_to_date = false;
	int n_device;

	for (n_device = 0; n_device < state_change->n_devices; n_device++) {
		struct drbd_device_state_change *device_state_change =
			&state_change->devices[n_device];
		enum drbd_disk_state *disk_state = device_state_change->disk_state;
		struct drbd_peer_device_state_change *peer_device_state_change =
			&state_change->peer_devices[
				n_device * state_change->n_connections + n_connection];
		enum drbd_disk_state *peer_disk_state = peer_device_state_change->disk_state;

		/* Do not unfence if some volume is not yet up-to-date. */
		if (disk_state[NEW] != D_UP_TO_DATE || peer_disk_state[NEW] != D_UP_TO_DATE)
			return false;

		/* Only unfence when the final volume becomes up-to-date. */
		if (peer_disk_state[OLD] != D_UP_TO_DATE)
			some_peer_was_not_up_to_date = true;
	}

	return some_peer_was_not_up_to_date;
}

static bool use_checksum_based_resync(struct drbd_peer_device *peer_device)
{
	struct drbd_connection *connection = peer_device->connection;
	struct drbd_device *device = peer_device->device;
	bool csums_after_crash_only;

	rcu_read_lock();
	csums_after_crash_only = rcu_dereference(connection->transport.net_conf)->csums_after_crash_only;
	rcu_read_unlock();
	/* A reconciliation resync runs over a pessimistic, mostly-matching bitmap
	 * between two full copies after a failure -- exactly where csums pay off,
	 * so use them there too (both the connected dagtag reconcile and the
	 * equal-UUID handshake reconcile set RECONCILIATION_RESYNC).
	 */
	return connection->agreed_pro_version >= 89 &&		/* supported? */
		connection->csums_tfm &&			/* configured? */
		(csums_after_crash_only == false		/* use for each resync? */
		 || test_bit(CRASHED_PRIMARY, &device->flags)	/* or only after Primary crash? */
		 || test_bit(RECONCILIATION_RESYNC, peer_device->flags));
}

static void drbd_run_resync(struct drbd_peer_device *peer_device, enum drbd_repl_state repl_state)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_bitmap *bm = device->bitmap;
	struct drbd_connection *connection = peer_device->connection;
	enum drbd_repl_state side = repl_is_sync_target(repl_state) ? L_SYNC_TARGET : L_SYNC_SOURCE;

	drbd_info(peer_device, "Began resync as %s (will sync %llu KB [%lu bits set]).\n",
			drbd_repl_str(repl_state),
			bm_bit_to_kb(bm, peer_device->rs_total),
			(unsigned long) peer_device->rs_total);

	if (side == L_SYNC_TARGET)
		drbd_uuid_set_exposed(device, peer_device->current_uuid, false);

	peer_device->use_csums = side == L_SYNC_TARGET ?
		use_checksum_based_resync(peer_device) : false;

	if (side == L_SYNC_TARGET &&
			!(peer_device->uuid_flags & UUID_FLAG_STABLE) &&
			!drbd_stable_sync_source_present(peer_device, NOW))
		set_bit(UNSTABLE_RESYNC, peer_device->flags);

	/* Since protocol 96, we must serialize drbd_gen_and_send_sync_uuid
	 * with w_send_oos, or the sync target will get confused as to
	 * how much bits to resync.  We cannot do that always, because for an
	 * empty resync and protocol < 95, we need to do it here, as we call
	 * drbd_resync_finished from here in that case.
	 * We drbd_gen_and_send_sync_uuid here for protocol < 96,
	 * and from after_state_ch otherwise. */
	if (side == L_SYNC_SOURCE && connection->agreed_pro_version < 96)
		drbd_gen_and_send_sync_uuid(peer_device);

	if (connection->agreed_pro_version < 95 && peer_device->rs_total == 0) {
		/* This still has a race (about when exactly the peers
		 * detect connection loss) that can lead to a full sync
		 * on next handshake. In 8.3.9 we fixed this with explicit
		 * resync-finished notifications, but the fix
		 * introduces a protocol change.  Sleeping for some
		 * time longer than the ping interval + timeout on the
		 * SyncSource, to give the SyncTarget the chance to
		 * detect connection loss, then waiting for a ping
		 * response (implicit in drbd_resync_finished) reduces
		 * the race considerably, but does not solve it. */
		if (side == L_SYNC_SOURCE) {
			struct drbd_net_conf *nc;
			int timeo;

			rcu_read_lock();
			nc = rcu_dereference(connection->transport.net_conf);
			timeo = nc->ping_int * HZ + nc->ping_timeo * HZ / 9;
			rcu_read_unlock();
			schedule_timeout_interruptible(timeo);
		}
		drbd_resync_finished(peer_device, D_MASK);
	}

	/* ns.conn may already be != peer_device->repl_state[NOW],
	 * we may have been paused in between, or become paused until
	 * the timer triggers.
	 * No matter, that is handled in resync_timer_fn() */
	if (side == L_SYNC_TARGET)
		drbd_uuid_resync_starting(peer_device);
	else
		drbd_uuid_resync_starting_source(peer_device);

	drbd_md_sync_if_dirty(device);
}


/* A resync-free connect concluded data identity from equal current UUIDs; bits
 * set for blocks the peer lacks contradict that, so keep them for the next
 * connect to repair (maybe_reconcile_equal_uuid_bitmap()).
 */
static void no_resync_connect_bm(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	unsigned long set = drbd_bm_total_weight(peer_device);
	bool keep = set && drbd_bitmap_slot_decides(peer_device);

	/* equal currents are no generation boundary; a bitmap UUID claiming one
	 * reads as a split brain
	 */
	down_write(&device->uuid_sem);
	drbd_uuid_set_bitmap(peer_device, 0);
	up_write(&device->uuid_sem);

	if (keep) {
		drbd_warn(peer_device,
			  "resync-free connect at equal current UUIDs, %lu bits stay out of sync\n",
			  set);
		drbd_print_uuids(peer_device, "cleared bm UUID, kept bitmap");
		return;
	}

	drbd_print_uuids(peer_device, "cleared bm UUID and bitmap");
	drbd_bitmap_io_from_worker(device, &drbd_bmio_clear_one_peer,
				   "clearing bm one peer",
				   BM_LOCK_CLEAR | BM_LOCK_BULK | BM_LOCK_SINGLE_SLOT,
				   peer_device);
}

/*
 * Perform after state change actions that may sleep.
 */
static int w_after_state_change(struct drbd_work *w, int unused)
{
	struct after_state_change_work *work =
		container_of(w, struct after_state_change_work, w);
	struct drbd_state_change *state_change = work->state_change;
	struct drbd_resource_state_change *resource_state_change = &state_change->resource[0];
	struct drbd_resource *resource = resource_state_change->resource;
	enum drbd_role *role = resource_state_change->role;
	bool *susp_uuid = resource_state_change->susp_uuid;
	bool *resume_held_for_outdate = resource_state_change->resume_held_for_outdate;
	struct drbd_peer_device *send_state_others = NULL;
	int n_device, n_connection;
	bool still_connected = false;
	bool try_become_up_to_date = false;
	bool healed_primary = false;
	bool send_flush_requests = false;

	notify_state_change(state_change);

	for (n_device = 0; n_device < state_change->n_devices; n_device++) {
		struct drbd_device_state_change *device_state_change = &state_change->devices[n_device];
		struct drbd_device *device = device_state_change->device;
		enum drbd_disk_state *disk_state = device_state_change->disk_state;
		bool have_ldev = extra_ldev_ref_for_after_state_chg(disk_state);
		bool *have_quorum = device_state_change->have_quorum;
		bool effective_disk_size_determined = false;
		bool device_stable[2], resync_target[2];
		bool rehandshake = false;
		bool data_accessible[2];
		bool all_peer_replication[2];
		bool resync_finished = false;
		bool some_peer_demoted = false;
		enum which_state which;

		for (which = OLD; which <= NEW; which++) {
			device_stable[which] = calc_device_stable(state_change, n_device, which);
			resync_target[which] = calc_resync_target(state_change, n_device, which);
			data_accessible[which] =
				calc_data_accessible(state_change, n_device, which);
			all_peer_replication[which] =
				drbd_all_peer_replication_change(state_change, n_device, which);

		}

		if (disk_state[NEW] == D_UP_TO_DATE)
			effective_disk_size_determined = true;

		for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
			enum drbd_repl_state *repl_state = state_change->peer_devices[
				n_device * state_change->n_connections + n_connection].repl_state;

			if ((repl_state[OLD] == L_SYNC_TARGET ||
			     repl_state[OLD] == L_PAUSED_SYNC_T) &&
			    repl_state[NEW] == L_ESTABLISHED)
				resync_finished = true;
		}

		/*
		 * In case we finished a resync as resync-target update all neighbors
		 * about having a bitmap_uuid of 0 towards the previous sync-source.
		 * That needs to go out before sending the new disk state
		 * to avoid a race where the other node might downgrade our disk
		 * state due to old UUID values. The loop below sends that state to
		 * all peers as soon as it reaches the former sync source.
		 */
		if (resync_finished)
			send_uuids_to_all_peer_devices(state_change, n_device);

		for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
			struct drbd_peer_device_state_change *peer_device_state_change =
				&state_change->peer_devices[
					n_device * state_change->n_connections + n_connection];
			struct drbd_peer_device *peer_device = peer_device_state_change->peer_device;
			enum drbd_disk_state *peer_disk_state = peer_device_state_change->disk_state;
			enum drbd_repl_state *repl_state = peer_device_state_change->repl_state;

			/* Writes withheld from acknowledgment waited for this
			 * resync; no answer settles them once it is gone.
			 */
			if (repl_is_sync_target(repl_state[OLD]) &&
			    !repl_is_sync_target(repl_state[NEW]))
				drbd_refuse_unsecured_writes(peer_device);

			/* The dagtag wait requests this peer asked as our sync
			 * target are void once we stopped being its source.
			 */
			if (repl_is_sync_source(repl_state[OLD]) &&
			    !repl_is_sync_source(repl_state[NEW]))
				drbd_dagtag_wait_reqs_source_gone(peer_device);

			if (disk_state[OLD] == D_INCONSISTENT && disk_state[NEW] == D_UP_TO_DATE &&
			    peer_disk_state[OLD] == D_INCONSISTENT && peer_disk_state[NEW] == D_UP_TO_DATE)
				send_state_others = peer_device;

			/* connect without resync or remote attach without resync */
			if (disk_state[NOW] >= D_OUTDATED && repl_state[NEW] == L_ESTABLISHED &&
			    ((repl_state[OLD] == L_OFF && peer_disk_state[NEW] >= D_OUTDATED) ||
			     (peer_disk_state[OLD] == D_DISKLESS && peer_disk_state[NEW] >= D_OUTDATED))) {
				u64 peer_current_uuid = peer_device->current_uuid & ~UUID_PRIMARY;
				u64 my_current_uuid = drbd_current_uuid(device) & ~UUID_PRIMARY;

				if (peer_current_uuid == my_current_uuid && get_ldev(device)) {
					no_resync_connect_bm(peer_device);
					put_ldev(device);
				}
			}
		}

		if (role[NEW] == R_PRIMARY && !data_accessible[OLD] && data_accessible[NEW])
			healed_primary = true;

		for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
			struct drbd_connection_state_change *connection_state_change = &state_change->connections[n_connection];
			struct drbd_connection *connection = connection_state_change->connection;
			enum drbd_conn_state *cstate = connection_state_change->cstate;
			enum drbd_role *peer_role = connection_state_change->peer_role;
			struct drbd_peer_device_state_change *peer_device_state_change =
				&state_change->peer_devices[
					n_device * state_change->n_connections + n_connection];
			struct drbd_peer_device *peer_device = peer_device_state_change->peer_device;
			enum drbd_repl_state *repl_state = peer_device_state_change->repl_state;
			enum drbd_disk_state *peer_disk_state = peer_device_state_change->disk_state;
			bool *resync_susp_user = peer_device_state_change->resync_susp_user;
			bool *resync_susp_peer = peer_device_state_change->resync_susp_peer;
			bool *resync_susp_dependency = peer_device_state_change->resync_susp_dependency;
			bool *resync_susp_max_parallel =
				peer_device_state_change->resync_susp_max_parallel;
			union drbd_state new_state =
				state_change_word(state_change, n_device, n_connection, NEW);
			bool send_uuids = false, send_state = false;
			bool cancelled_leg, outdated_peer;

			/* Send UUIDs again if they changed while establishing the connection */
			if (repl_state[OLD] == L_OFF && repl_state[NEW] > L_OFF &&
			    peer_device->comm_current_uuid != drbd_resolved_uuid(peer_device, NULL))
				send_uuids = true;

			if (repl_state[NEW] > L_OFF && device_stable[OLD] != device_stable[NEW])
				send_uuids = true;

			if (send_uuids)
				drbd_send_uuids(peer_device, 0, 0);

			if (peer_disk_state[NEW] == D_UP_TO_DATE)
				effective_disk_size_determined = true;

			if (!(role[OLD] == R_PRIMARY && !data_accessible[OLD]) &&
			     (role[NEW] == R_PRIMARY && !data_accessible[NEW]) &&
			    !test_bit(UNREGISTERED, &device->flags))
				drbd_maybe_khelper(device, connection, "pri-on-incon-degr");

			/* Became sync source.  With protocol >= 96, we still need to send out
			 * the sync uuid now. Need to do that before any drbd_send_state, or
			 * the other side may go "paused sync" before receiving the sync uuids,
			 * which is unexpected. */
			if (!(repl_state[OLD] == L_SYNC_SOURCE || repl_state[OLD] == L_PAUSED_SYNC_S) &&
			     (repl_state[NEW] == L_SYNC_SOURCE || repl_state[NEW] == L_PAUSED_SYNC_S) &&
			    connection->agreed_pro_version >= 96 && connection->agreed_pro_version < 110 &&
			    get_ldev(device)) {
				drbd_gen_and_send_sync_uuid(peer_device);
				put_ldev(device);
			}

			/* Do not change the order of the if above and the two below... */
			if (peer_disk_state[OLD] < D_NEGOTIATING &&
			    peer_disk_state[NEW] == D_NEGOTIATING) { /* attach on the peer */
				/* we probably will start a resync soon.
				 * make sure those things are properly reset. */
				peer_device->rs_total = 0;
				peer_device->rs_failed = 0;

				drbd_send_uuids_peer_attach(peer_device);
			}
			/* No point in queuing send_bitmap if we don't have a connection
			 * anymore, so check also the _current_ state, not only the new state
			 * at the time this work was queued. */
			if (repl_state[OLD] != L_WF_BITMAP_S && repl_state[NEW] == L_WF_BITMAP_S &&
			    peer_device->repl_state[NOW] == L_WF_BITMAP_S) {
				/* Now that the connection is L_WF_BITMAP_S,
				 * new requests will be sent to the peer as
				 * P_OUT_OF_SYNC packets. However, active
				 * requests may not have been communicated to
				 * the peer and may not yet be marked in the
				 * local bitmap. Mark these requests in the
				 * bitmap before reading and sending that
				 * bitmap. This may set bits unnecessarily, but
				 * it does no harm to resync a small amount of
				 * additional data. */
				drbd_set_pending_out_of_sync(peer_device, false);
				/* ldev_safe: ref from extra_ldev_ref_for_after_state_chg() */
				drbd_queue_bitmap_io(device, &drbd_send_bitmap, NULL,
						"send_bitmap (WFBitMapS)",
						BM_LOCK_SET | BM_LOCK_CLEAR | BM_LOCK_BULK | BM_LOCK_SINGLE_SLOT,
						peer_device);
			}

			if (peer_role[OLD] == R_PRIMARY && peer_role[NEW] == R_SECONDARY)
				some_peer_demoted = true;

			/* Last part of the attaching process ... */
			if (cstate[NEW] == C_CONNECTED && /* repl_state[NEW] might still be L_OFF */
			    disk_state[OLD] == D_ATTACHING && disk_state[NEW] >= D_NEGOTIATING) {
				drbd_send_sizes(peer_device, 0, 0);  /* to start sync... */
				drbd_send_uuids(peer_device, 0, 0);
				drbd_send_state(peer_device, new_state);
			}

			/* Started resync, tell peer if drbd9 */
			if (repl_state[NEW] >= L_SYNC_SOURCE && repl_state[NEW] <= L_PAUSED_SYNC_T &&
			    (repl_state[OLD] < L_SYNC_SOURCE || repl_state[OLD] > L_PAUSED_SYNC_T))
				send_state = true;

			/* We want to pause/continue resync, tell peer. */
			if (repl_state[NEW] >= L_ESTABLISHED &&
			    ((resync_susp_comb_dep_sc(state_change, n_device, n_connection, OLD) !=
			      resync_susp_comb_dep_sc(state_change, n_device, n_connection, NEW)) ||
			     (resync_susp_user[OLD] != resync_susp_user[NEW]) ||
			     (resync_susp_max_parallel[OLD] != resync_susp_max_parallel[NEW])))
				send_state = true;

			/* finished resync, tell sync source */
			if ((repl_state[OLD] == L_SYNC_TARGET || repl_state[OLD] == L_PAUSED_SYNC_T) &&
			    repl_state[NEW] == L_ESTABLISHED)
				send_state = true;

			/* In case one of the isp bits got set, suspend other devices. */
			if (!(resync_susp_dependency[OLD] || resync_susp_peer[OLD] || resync_susp_user[OLD]) &&
			     (resync_susp_dependency[NEW] || resync_susp_peer[NEW] || resync_susp_user[NEW]))
				/* ldev_safe: ref from extra_ldev_ref_for_after_state_chg() */
				suspend_other_sg(device);

			/* Make sure the peer gets informed about eventual state
			   changes (ISP bits) while we were in L_OFF. */
			if (repl_state[OLD] == L_OFF && repl_state[NEW] >= L_ESTABLISHED)
				send_state = true;

			if (repl_state[OLD] != L_AHEAD && repl_state[NEW] == L_AHEAD)
				send_state = true;

			/* We are in the progress to start a full sync. SyncTarget sets all slots. */
			if (repl_state[OLD] != L_STARTING_SYNC_T && repl_state[NEW] == L_STARTING_SYNC_T)
				/* ldev_safe: ref from extra_ldev_ref_for_after_state_chg() */
				drbd_queue_bitmap_io(device,
					&drbd_bmio_set_all_n_write, &abw_start_sync,
					"set_n_write from StartingSync",
					BM_LOCK_CLEAR | BM_LOCK_BULK,
					peer_device);

			/* We are in the progress to start a full sync. SyncSource one slot. */
			if (repl_state[OLD] != L_STARTING_SYNC_S && repl_state[NEW] == L_STARTING_SYNC_S)
				/* ldev_safe: ref from extra_ldev_ref_for_after_state_chg() */
				drbd_queue_bitmap_io(device,
					&drbd_bmio_set_n_write, &abw_start_sync,
					"set_n_write from StartingSync",
					BM_LOCK_CLEAR | BM_LOCK_BULK | BM_LOCK_SINGLE_SLOT,
					peer_device);

			/* A backing device that grew under DRBD reaches the
			 * cluster only through a size transaction; see
			 * drbd_auto_grow().  A peer that was not here may
			 * bring space with it, so what the cluster answered
			 * before says nothing about what it answers now.
			 */
			if (repl_state[OLD] == L_OFF && repl_state[NEW] >= L_ESTABLISHED)
				device->auto_grow_asked = 0;

			/* Ask where the answer can be a new one: a connection
			 * that has settled, and the end of a resync, which a
			 * transaction has to wait for anyway.  An online
			 * verify and a pull-ahead phase both start from
			 * L_ESTABLISHED, where this was asked already, so
			 * coming back from them is no edge.
			 */
			if (repl_state[NEW] == L_ESTABLISHED &&
			    repl_state[OLD] != L_ESTABLISHED &&
			    repl_state[OLD] != L_VERIFY_S &&
			    repl_state[OLD] != L_VERIFY_T &&
			    repl_state[OLD] != L_AHEAD &&
			    repl_state[OLD] != L_BEHIND)
				drbd_device_post_work(device, AUTO_GROW);

			/* Disks got bigger while they were detached */
			if (disk_state[NEW] > D_NEGOTIATING && peer_disk_state[NEW] > D_NEGOTIATING &&
			    test_and_clear_bit(RESYNC_AFTER_NEG, peer_device->flags)) {
				if (repl_state[NEW] == L_ESTABLISHED)
					resync_after_online_grow(peer_device);
			}

			/* A resync finished or aborted, wake paused devices... */
			if ((repl_state[OLD] > L_ESTABLISHED && repl_state[NEW] <= L_ESTABLISHED) ||
			    (resync_susp_peer[OLD] && !resync_susp_peer[NEW]) ||
			    (resync_susp_user[OLD] && !resync_susp_user[NEW])) {
				/* ldev_safe: ref from extra_ldev_ref_for_after_state_chg() */
				resume_next_sg(device);
				drbd_apply_resync_max_parallel();
			} else if (repl_holds_resync_slot(repl_state[OLD]) &&
				   !repl_holds_resync_slot(repl_state[NEW])) {
				drbd_apply_resync_max_parallel();
			}

			/* sync target done with resync. Explicitly notify all peers. Our sync
			   source should even know by himself, but the others need that info. */
			if (disk_state[OLD] < D_UP_TO_DATE && repl_state[OLD] >= L_SYNC_SOURCE && repl_state[NEW] == L_ESTABLISHED)
				send_new_state_to_all_peer_devices(state_change, n_device);

			/* Outdated myself, or became D_UP_TO_DATE tell peers
			 * Do not do it, when the local node was forced from R_SECONDARY to R_PRIMARY,
			 * because that is part of the 2-phase-commit and that is necessary to trigger
			 * the initial resync. */
			if ((disk_state[NEW] >= D_INCONSISTENT && disk_state[NEW] != disk_state[OLD] &&
			     repl_state[OLD] >= L_ESTABLISHED && repl_state[NEW] >= L_ESTABLISHED) &&
			    !(role[OLD] == R_SECONDARY && role[NEW] == R_PRIMARY))
				send_state = true;

			/* diskless peers need to be informed about quorum changes, since they consider
			   the quorum state of the diskfull nodes. */
			if (have_quorum[OLD] != have_quorum[NEW] && disk_state[NEW] >= D_INCONSISTENT)
				send_state = true;

			/* Skipped resync with peer_device, tell others... */
			if (send_state_others && send_state_others != peer_device)
				send_state = true;

			/* This triggers bitmap writeout of potentially still unwritten pages
			 * if the resync finished cleanly, or aborted because of peer disk
			 * failure, or on transition from resync back to AHEAD/BEHIND.
			 *
			 * Connection loss is handled in conn_disconnect() by the receiver.
			 *
			 * For resync aborted because of local disk failure, we cannot do
			 * any bitmap writeout anymore.
			 *
			 * No harm done if some bits change during this phase.
			 */
			if ((repl_state[OLD] > L_ESTABLISHED && repl_state[OLD] < L_AHEAD) &&
			    (repl_state[NEW] == L_ESTABLISHED || repl_state[NEW] >= L_AHEAD) &&
			    get_ldev(device)) {
				drbd_queue_bitmap_io(device, &drbd_bm_write_copy_pages, NULL,
					"write from resync_finished", BM_LOCK_BULK,
					NULL);
				put_ldev(device);
			}

			/* Verify finished, or reached stop sector.  Peer did not know about
			 * the stop sector, and we may even have changed the stop sector during
			 * verify to interrupt/stop early.  Send the new state. */
			if (repl_state[OLD] == L_VERIFY_S && repl_state[NEW] == L_ESTABLISHED
			    && verify_can_do_stop_sector(peer_device))
				send_new_state_to_all_peer_devices(state_change, n_device);

			if (disk_state[NEW] == D_DISKLESS &&
			    cstate[NEW] == C_STANDALONE &&
			    role[NEW] == R_SECONDARY) {
				if (resync_susp_dependency[OLD] != resync_susp_dependency[NEW])
					/* ldev_safe: ref from extra_ldev_ref_for_after_state_chg */
					resume_next_sg(device);
			}

			if (device_stable[OLD] && !device_stable[NEW] &&
			    repl_state[NEW] >= L_ESTABLISHED && get_ldev(device)) {
				/* Inform peers about being unstable...
				   Maybe it would be a better idea to have the stable bit as
				   part of the state (and being sent with the state) */
				drbd_send_uuids(peer_device, 0, 0);
				put_ldev(device);
			}

			if (send_state && cstate[NEW] == C_CONNECTED)
				drbd_send_state(peer_device, new_state);

			/* A paused leg that ended without resync may still hold bits */
			cancelled_leg = repl_state[OLD] == L_PAUSED_SYNC_T &&
				repl_state[NEW] == L_ESTABLISHED &&
				(drbd_bm_total_weight(peer_device) || peer_device->dirty_bits);

			/* Our disk rose from Inconsistent, or our paused leg toward
			 * an Outdated peer ended. The peer lifts its Outdated mark
			 * on a connect, on our GOT_STABLE, or when our disk rises
			 * from Outdated (sanitize_state()). A rise from Inconsistent
			 * triggers none of them, and none looks at the bits we hold
			 * toward the peer. Resync those bits, or let the peer lift
			 * its mark, from rehandshake_work. It sends no GOT_STABLE.
			 */
			outdated_peer = repl_state[NEW] == L_ESTABLISHED &&
				peer_disk_state[NEW] == D_OUTDATED &&
				disk_state[NEW] == D_UP_TO_DATE && device_stable[NEW] &&
				connection->agreed_pro_version >= 110 &&
				(disk_state[OLD] == D_INCONSISTENT ||
				 repl_state[OLD] == L_PAUSED_SYNC_T);
			if (outdated_peer) {
				set_bit(REHANDSHAKE_OUTDATED, peer_device->flags);
				rehandshake = true;
			} else if (((!device_stable[OLD] && device_stable[NEW]) ||
			     (resync_target[OLD] && !resync_target[NEW] && device_stable[NEW])) &&
			    (cancelled_leg || !(repl_state[OLD] == L_SYNC_TARGET ||
						repl_state[OLD] == L_PAUSED_SYNC_T)) &&
			    !(peer_role[OLD] == R_PRIMARY) && disk_state[NEW] >= D_OUTDATED &&
			    repl_state[NEW] >= L_ESTABLISHED &&
			    get_ldev(device)) {
				/* Offer all peers a resync, with the exception of ...
				   ... the node that made me up-to-date (with a resync)
				   ... I was primary
				   ... the peer that transitioned from primary to secondary
				*/
				drbd_send_uuids(peer_device, UUID_FLAG_GOT_STABLE, 0);
				if (peer_disk_state[NEW] == D_OUTDATED &&
				    peer_device->uuid_flags & UUID_FLAG_STABLE)
					drbd_predict_peer_upgrade(peer_device);
				put_ldev(device);
			}

			if (disk_state[OLD] == D_OUTDATED && disk_state[NEW] >= D_CONSISTENT &&
			    peer_disk_state[NEW] == D_OUTDATED &&
			    repl_state[NEW] == L_ESTABLISHED &&
			    role[NEW] == R_SECONDARY && device_stable[NEW])
				drbd_predict_peer_upgrade(peer_device);

			if (peer_disk_state[OLD] == D_UP_TO_DATE &&
			    (peer_disk_state[NEW] == D_FAILED || peer_disk_state[NEW] == D_INCONSISTENT) &&
			    drbd_gen_obligation_mint_start(device))
				/* When a peer disk goes from D_UP_TO_DATE to D_FAILED
				 * or D_INCONSISTENT we know that a write failed on that
				 * node.  Mint right now, not at the next write.  Refused,
				 * an earlier obligation is already being minted.
				 */
				drbd_device_post_work(device, MAKE_NEW_CUR_UUID);

			/* A diskless-primary reconcile peer we asserted UpToDate on its
			 * predecessor generation has now settled UpToDate -- the connection
			 * handshake is complete and the peer knows our role.  Only now is it
			 * safe to relabel it forward to our (real) current generation: hand the
			 * work to the sender so the P_CURRENT_UUID is ordered after the replayed
			 * writes, and the peer takes the adopt path rather than outdating.  See
			 * diskless_with_peers_different_current_uuids().
			 */
			if (peer_disk_state[NEW] == D_UP_TO_DATE &&
			    peer_disk_state[OLD] != D_UP_TO_DATE &&
			    test_bit(RECONCILE_INJECT_CUR_UUID, peer_device->flags))
				drbd_peer_device_post_work(peer_device, SEND_RECONCILE_UUID);

			if (disk_state[OLD] > D_FAILED && disk_state[NEW] == D_FAILED &&
			    role[NEW] == R_PRIMARY && drbd_gen_obligation_mint_start(device))
				/* Our own disk failed while we are Primary: same as above. */
				drbd_device_post_work(device, MAKE_NEW_CUR_UUID);

			if (repl_state[OLD] != L_VERIFY_S && repl_state[NEW] == L_VERIFY_S) {
				drbd_info(peer_device, "Starting Online Verify from sector %llu\n",
						(unsigned long long)peer_device->ov_position);
				drbd_queue_work_if_unqueued(
						&peer_device->connection->sender_work,
						&peer_device->resync_work);
			}

			if (!repl_is_sync(repl_state[OLD]) && repl_is_sync(repl_state[NEW]))
				/* ldev_safe: ref from extra_ldev_ref_for_after_state_chg() */
				drbd_run_resync(peer_device, repl_state[NEW]);

			if (repl_is_sync(repl_state[OLD]) && !repl_is_sync(repl_state[NEW]))
				drbd_last_resync_request(peer_device, false);

			if (peer_device_state_change->repl_state[OLD] != L_SYNC_TARGET &&
					peer_device_state_change->repl_state[NEW] == L_SYNC_TARGET)
				drbd_queue_work_if_unqueued(
						&peer_device->connection->sender_work,
						&peer_device->resync_work);

			if (!(repl_is_sync_target(repl_state[OLD]) &&
					all_peer_replication[OLD]) &&
					repl_is_sync_target(repl_state[NEW]) &&
					all_peer_replication[NEW])
				send_flush_requests = true;

			if (!peer_device_state_change->peer_replication[OLD] &&
					peer_device_state_change->peer_replication[NEW])
				drbd_send_enable_replication(peer_device, true);
		}

		if (((role[OLD] == R_PRIMARY && role[NEW] == R_SECONDARY) || some_peer_demoted) &&
		    get_ldev(device)) {
			/* The some_peer_demoted case is superseded by
			 * handle_neighbor_demotion(). We keep this call for
			 * compatibility until support for protocol version 121
			 * is removed.
			 *
			 * No changes to the bitmap expected after this point, so write out any
			 * changes up to now to ensure that the metadata disk has the full
			 * bitmap content. Even if the bitmap changes (e.g. it was dual primary)
			 * no harm was done if it did change. */
			drbd_bitmap_io_from_worker(device, &drbd_bm_write,
						   "demote", BM_LOCK_SET | BM_LOCK_CLEAR | BM_LOCK_BULK,
						   NULL);
			put_ldev(device);
		}

		/* Make sure the effective disk size is stored in the metadata
		 * if a local disk is attached and either the local disk state
		 * or a peer disk state is D_UP_TO_DATE.  */
		if (effective_disk_size_determined && get_ldev(device)) {
			sector_t size = get_capacity(device->vdisk);

			if (device->ldev->md.effective_size != size) {
				char ppb[10];

				drbd_info(device, "persisting effective size = %s (%llu KB)\n",
				     ppsize(ppb, size >> 1),
				     (unsigned long long)size >> 1);
				device->ldev->md.effective_size = size;
				drbd_md_mark_dirty(device);
			}
			put_ldev(device);
		}

		/* first half of local IO error, failure to attach,
		 * or administrative detach */
		if ((disk_state[OLD] != D_FAILED && disk_state[NEW] == D_FAILED) ||
		    (disk_state[OLD] != D_DETACHING && disk_state[NEW] == D_DETACHING)) {
			enum drbd_io_error_p eh = EP_PASS_ON;
			int was_io_error = 0;

			/* Our cleanup here with the transition to D_DISKLESS.
			 * It is still not safe to dereference ldev here, since
			 * we might come from an failed Attach before ldev was set. */
			/* ldev_safe: ref from extra_ldev_ref_for_after_state_chg() */
			if (have_ldev && device->ldev) {
				rcu_read_lock();
				eh = rcu_dereference(device->ldev->disk_conf)->on_io_error;
				rcu_read_unlock();

				was_io_error = disk_state[NEW] == D_FAILED;

				/* Intentionally call this handler first, before drbd_send_state().
				 * See: 2932204 drbd: call local-io-error handler early
				 * People may chose to hard-reset the box from this handler.
				 * It is useful if this looks like a "regular node crash". */
				if (was_io_error && eh == EP_CALL_HELPER)
					drbd_maybe_khelper(device, NULL, "local-io-error");

				/* Immediately allow completion of all application IO,
				 * that waits for completion from the local disk,
				 * if this was a force-detach due to disk_timeout
				 * or administrator request (drbdsetup detach --force).
				 * Do NOT abort otherwise.
				 * Aborting local requests may cause serious problems,
				 * if requests are completed to upper layers already,
				 * and then later the already submitted local bio completes.
				 * This can cause DMA into former bio pages that meanwhile
				 * have been re-used for other things.
				 * So aborting local requests may cause crashes,
				 * or even worse, silent data corruption.
				 */
				if (test_bit(FORCE_DETACH, &device->flags))
					tl_abort_disk_io(device);

				send_new_state_to_all_peer_devices(state_change, n_device);

				/* In case we want to get something to stable storage still,
				 * this may be the last chance.
				 * Following put_ldev may transition to D_DISKLESS. */
				drbd_bitmap_io_from_worker(device, &drbd_bm_write,
						"detach", BM_LOCK_SET | BM_LOCK_CLEAR | BM_LOCK_BULK,
						NULL);
				drbd_md_sync_if_dirty(device);
			}
		}

		/* second half of local IO error, failure to attach,
		 * or administrative detach,
		 * after local_cnt references have reached zero again */
		if (disk_state[OLD] != D_DISKLESS && disk_state[NEW] == D_DISKLESS) {
			/* We must still be diskless,
			 * re-attach has to be serialized with this! */
			if (device->disk_state[NOW] != D_DISKLESS)
				drbd_err(device,
					"ASSERT FAILED: disk is %s while going diskless\n",
					drbd_disk_str(device->disk_state[NOW]));

			/* we may need to cancel the md_sync timer */
			timer_delete_sync(&device->md_sync_timer);

			if (have_ldev)
				send_new_state_to_all_peer_devices(state_change, n_device);
		}

		if (have_ldev)
			put_ldev(device);

		/* Notify peers that I had a local IO error and did not detach. */
		if (disk_state[OLD] == D_UP_TO_DATE && disk_state[NEW] == D_INCONSISTENT)
			send_new_state_to_all_peer_devices(state_change, n_device);

		/* Testing EMPTY_TWOPC_PENDING would cause more queuing than necessary */
		if (should_try_become_up_to_date(device, disk_state, NOW))
			try_become_up_to_date = true;

		if (test_and_clear_bit(TRY_TO_GET_RESYNC, &device->flags)) {
			/* Got connected to a diskless primary */
			kref_get(&device->kref);
			if (!schedule_work(&device->try_get_resynced_work))
				kref_put(&device->kref, drbd_destroy_device);
		}

		/* Write the in-core AL now rather than at the next write */
		if (get_ldev(device)) {
			drbd_al_enable_now(device);
			put_ldev(device);
		}

		if (rehandshake) {
			kref_get(&device->kref);
			if (!schedule_work(&device->rehandshake_work))
				kref_put(&device->kref, drbd_destroy_device);
		}

		drbd_md_sync_if_dirty(device);

		if (role[NEW] == R_PRIMARY && have_quorum[OLD] && !have_quorum[NEW])
			drbd_maybe_khelper(device, NULL, "quorum-lost");

		/* gen-rotate reason: DEGRADE (lost quorum/data then regained).
		 * The susp_uuid clear further below is the edge that lifts the last
		 * suspension, so mint before it: a volume that stays armed keeps
		 * blocking its own first write, but writes the walk gives up there
		 * complete to the application, and need the generation first.
		 */
		if (!susp_uuid[OLD] && susp_uuid[NEW])
			drbd_gen_obligation_mint_before_resume(device, 0);

		if (disk_state[OLD] > D_DISKLESS && disk_state[NEW] == D_DISKLESS)
			drbd_reconsider_queue_parameters(device, NULL);
	}

	if (role[OLD] == R_PRIMARY && role[NEW] == R_SECONDARY)
		send_role_to_all_peers(state_change);

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_connection_state_change *connection_state_change = &state_change->connections[n_connection];
		struct drbd_connection *connection = connection_state_change->connection;
		enum drbd_conn_state *cstate = connection_state_change->cstate;
		bool *susp_fen = connection_state_change->susp_fen;
		enum drbd_fencing_policy fencing_policy;

		if (cstate[NEW] == C_CONNECTED && send_flush_requests &&
				connection->agreed_pro_version >= 123) {
			u64 current_flush_sequence;

			spin_lock_irq(&resource->initiator_flush_lock);
			/* Requirement: At least the value from the corresponding state change */
			current_flush_sequence = resource->current_flush_sequence;
			spin_unlock_irq(&resource->initiator_flush_lock);

			drbd_send_flush_requests(connection, current_flush_sequence);
		}

		/*
		 * A flush round that reached us before this connect committed
		 * was not forwarded on it. Forward it now, nothing else may.
		 */
		if (cstate[OLD] != C_CONNECTED && cstate[NEW] == C_CONNECTED) {
			read_lock_irq(&resource->state_rwlock);
			if (connection->cstate[NOW] == C_CONNECTED)
				drbd_queue_ack_sender_work(connection, &connection->peer_ack_work);
			read_unlock_irq(&resource->state_rwlock);
		}

		/* Upon network configuration, we need to start the receiver */
		if (cstate[OLD] == C_STANDALONE && cstate[NEW] == C_UNCONNECTED)
			drbd_thread_start(&connection->receiver);

		if (susp_fen[NEW])
			check_may_resume_io_after_fencing(state_change, n_connection);

		rcu_read_lock();
		fencing_policy = connection->fencing_policy;
		rcu_read_unlock();
		if (fencing_policy != FP_DONT_CARE &&
				drbd_should_unfence(state_change, n_connection))
			drbd_maybe_khelper(NULL, connection, "unfence-peer");
	}

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_connection_state_change *connection_state_change = &state_change->connections[n_connection];
		enum drbd_conn_state *cstate = connection_state_change->cstate;

		if (cstate[NEW] == C_CONNECTED || cstate[NEW] == C_CONNECTING)
			still_connected = true;
	}

	if (susp_uuid[NEW]) {
		unsigned long irq_flags;

		begin_state_change(resource, &irq_flags, CS_VERBOSE);
		resource->susp_uuid[NEW] = false;
		end_state_change(resource, &irq_flags, "susp-uuid");
	}

	if (try_become_up_to_date || healed_primary)
		drbd_schedule_empty_twopc(resource);

	/* The Primary regained data access but sanitize_state held its resume
	 * because a far-away member must be outdated first.  Drive that from
	 * here.
	 */
	if (!resume_held_for_outdate[OLD] && resume_held_for_outdate[NEW])
		drbd_schedule_resume_twopc(resource);

	if (!still_connected)
		mod_timer_pending(&resource->twopc_timer, jiffies);

	if (work->done)
		complete(work->done);
	forget_state_change(state_change);
	kfree(work);

	return 0;
}

static bool local_state_change(enum chg_state_flags flags)
{
	return flags & (CS_HARD | CS_LOCAL_ONLY);
}

static enum drbd_state_rv
__peer_request(struct drbd_connection *connection, int vnr,
	       union drbd_state mask, union drbd_state val)
{
	enum drbd_state_rv rv = SS_SUCCESS;

	if (connection->cstate[NOW] == C_CONNECTED) {
		enum drbd_packet cmd = (vnr == -1) ? P_CONN_ST_CHG_REQ : P_STATE_CHG_REQ;

		if (!conn_send_state_req(connection, vnr, cmd, mask, val)) {
			set_bit(TWOPC_PREPARED, &connection->flags);
			rv = SS_CW_SUCCESS;
		}
	}
	return rv;
}

static enum drbd_state_rv __peer_reply(struct drbd_connection *connection)
{
	if (test_and_clear_bit(TWOPC_NO, &connection->flags))
		return SS_CW_FAILED_BY_PEER;
	if (test_and_clear_bit(TWOPC_YES, &connection->flags) ||
	    !test_bit(TWOPC_PREPARED, &connection->flags))
		return SS_CW_SUCCESS;

	/* This is DRBD 9.x <-> 8.4 compat code.
	 * Consistent with __peer_request() above:
	 * No more connection: fake success. */
	if (connection->cstate[NOW] != C_CONNECTED)
		return SS_SUCCESS;
	return SS_UNKNOWN_ERROR;
}

static bool when_done_lock(struct drbd_resource *resource,
			   unsigned long *irq_flags)
{
	write_lock_irqsave(&resource->state_rwlock, *irq_flags);
	if (!resource->remote_state_change && !test_bit(TWOPC_WORK_PENDING, &resource->flags))
		return true;
	write_unlock_irqrestore(&resource->state_rwlock, *irq_flags);
	return false;
}

/**
 * complete_remote_state_change  -  Wait for other remote state changes to complete
 * @resource: DRBD resource.
 * @irq_flags: IRQ flags from begin_state_change.
 */
static void complete_remote_state_change(struct drbd_resource *resource,
					 unsigned long *irq_flags)
{
	if (resource->remote_state_change) {
		enum chg_state_flags flags = resource->state_change_flags;

		begin_remote_state_change(resource, irq_flags);
		for (;;) {
			long t = twopc_timeout(resource);

			t = wait_event_timeout(resource->twopc_wait,
				   when_done_lock(resource, irq_flags), t);
			if (t)
				break;
			if (when_done_lock(resource, irq_flags)) {
				drbd_info(resource, "Two-phase commit: "
					  "not woken up in time\n");
				break;
			}
		}
		__end_remote_state_change(resource, flags);
	}
}

static enum drbd_state_rv
change_peer_state(struct drbd_connection *connection, int vnr,
		  union drbd_state mask, union drbd_state val, unsigned long *irq_flags)
{
	struct drbd_resource *resource = connection->resource;
	enum chg_state_flags flags = resource->state_change_flags | CS_TWOPC;
	enum drbd_state_rv rv;

	if (!expect(resource, flags & CS_SERIALIZE))
		return SS_CW_FAILED_BY_PEER;

	complete_remote_state_change(resource, irq_flags);

	resource->remote_state_change = true;
	resource->twopc_reply.initiator_node_id = resource->res_opts.node_id;
	resource->twopc_reply.tid = 0;
	/* A reply to the request of an earlier round can still be set, having
	 * arrived after __peer_reply() stopped waiting for it. Discard it before
	 * asking again, so that the answer we read is to this request.
	 */
	clear_bit(TWOPC_YES, &connection->flags);
	clear_bit(TWOPC_NO, &connection->flags);
	begin_remote_state_change(resource, irq_flags);
	rv = __peer_request(connection, vnr, mask, val);
	if (rv == SS_CW_SUCCESS) {
		wait_event(resource->state_wait,
			((rv = __peer_reply(connection)) != SS_UNKNOWN_ERROR));
		clear_bit(TWOPC_PREPARED, &connection->flags);
	}
	end_remote_state_change(resource, irq_flags, flags);
	return rv;
}

static enum drbd_state_rv
__cluster_wide_request(struct drbd_resource *resource, struct twopc_request *request,
		       u64 reach_immediately, const u8 *fwd, unsigned int fwd_size)
{
	enum drbd_packet cmd = request->cmd;
	struct drbd_connection *connection;
	enum drbd_state_rv rv = SS_SUCCESS;
	u64 im;

	for_each_connection_ref(connection, im, resource) {
		u64 mask;
		int err;

		/* The prepared set and the replies are cleared where the transaction
		 * ends, so a connection this attempt skips carries none from an
		 * earlier one.
		 */
		clear_bit(TWOPC_PREPARED, &connection->flags);

		if (connection->agreed_pro_version < 110)
			continue;
		mask = NODE_MASK(connection->peer_node_id);
		if (reach_immediately & mask)
			set_bit(TWOPC_PREPARED, &connection->flags);
		else
			continue;

		err = conn_send_twopc_request(connection, request, &resource->twopc, fwd, fwd_size);
		if (err) {
			clear_bit(TWOPC_PREPARED, &connection->flags);
			wake_up(&resource->work.q_wait);
			/* The send failed, so this connection is done, but
			 * nothing has told the state machine yet: a send error
			 * changes no state on its way out. Say it here, where it
			 * was discovered, as the ping and ping-ack senders do.
			 */
			change_cstate(connection, C_NETWORK_FAILURE, CS_HARD);
			continue;
		}
		if (cmd == P_TWOPC_PREPARE || cmd == P_TWOPC_PREP_RSZ)
			drbd_queue_ping(connection);
		rv = SS_CW_SUCCESS;
	}
	return rv;
}

bool drbd_twopc_between_peer_and_me(struct drbd_connection *connection)
{
	const int my_node_id = connection->resource->res_opts.node_id;
	struct twopc_reply *o = &connection->resource->twopc_reply;

	return ((o->target_node_id == my_node_id || o->target_node_id == -1) &&
		o->initiator_node_id == connection->peer_node_id) ||
		((o->target_node_id == connection->peer_node_id || o->target_node_id == -1) &&
		 o->initiator_node_id == my_node_id);
}

bool cluster_wide_reply_ready(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	bool connect_ready = true;
	bool have_no = resource->twopc_reply.state_change_failed;
	bool have_retry = false;
	bool all_yes = true;

	if (test_bit(TWOPC_ABORT_LOCAL, &resource->flags))
		return true;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (connection->agreed_pro_version >= 118 &&
				!idr_is_empty(&resource->devices) &&
				resource->twopc_reply.is_connect &&
				drbd_twopc_between_peer_and_me(connection) &&
				!test_bit(CONN_HANDSHAKE_READY, &connection->flags))
			connect_ready = false;

		if (!test_bit(TWOPC_PREPARED, &connection->flags))
			continue;
		/* A prepared peer that is no longer connected cannot reply; count
		 * that as a retry. A connect/disconnect target is transitional.
		 */
		if (connection->cstate[NOW] < C_CONNECTED &&
		    !((resource->twopc_reply.is_connect || resource->twopc_reply.is_disconnect) &&
		      connection->peer_node_id == resource->twopc_reply.target_node_id)) {
			have_retry = true;
			continue;
		}
		if (test_bit(TWOPC_NO, &connection->flags))
			have_no = true;
		if (test_bit(TWOPC_RETRY, &connection->flags))
			have_retry = true;
		if (!test_bit(TWOPC_YES, &connection->flags))
			all_yes = false;
	}
	rcu_read_unlock();

	return have_retry || (connect_ready && (have_no || all_yes));
}

static enum drbd_state_rv get_cluster_wide_reply(struct drbd_resource *resource,
						 struct change_context *context)
{
	struct drbd_connection *connection, *failed_by = NULL;
	bool handshake_disconnect = false;
	bool handshake_retry = false;
	bool have_no = resource->twopc_reply.state_change_failed;
	bool have_retry = false;
	enum drbd_state_rv rv = SS_CW_SUCCESS;

	if (test_bit(TWOPC_ABORT_LOCAL, &resource->flags))
		return SS_CONCURRENT_ST_CHG;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (resource->twopc_reply.is_connect &&
				drbd_twopc_between_peer_and_me(connection)) {
			if (test_bit(CONN_HANDSHAKE_DISCONNECT, &connection->flags))
				handshake_disconnect = true;
			if (test_bit(CONN_HANDSHAKE_RETRY, &connection->flags))
				handshake_retry = true;
		}

		if (!test_bit(TWOPC_PREPARED, &connection->flags))
			continue;
		/* As in cluster_wide_reply_ready(). */
		if (connection->cstate[NOW] < C_CONNECTED &&
		    !((resource->twopc_reply.is_connect || resource->twopc_reply.is_disconnect) &&
		      connection->peer_node_id == resource->twopc_reply.target_node_id)) {
			have_retry = true;
			continue;
		}
		if (test_bit(TWOPC_NO, &connection->flags)) {
			failed_by = connection;
			have_no = true;
		}
		if (test_bit(TWOPC_RETRY, &connection->flags))
			have_retry = true;
	}

	if (have_retry)
		rv = SS_CONCURRENT_ST_CHG;
	else if (handshake_retry)
		rv = SS_HANDSHAKE_RETRY;
	else if (handshake_disconnect)
		rv = SS_HANDSHAKE_DISCONNECT;
	else if (have_no) {
		if (context && failed_by)
			_drbd_state_err(context, "Declined by peer %s (id: %d), see the kernel log there",
					rcu_dereference(failed_by->transport.net_conf)->name,
					failed_by->peer_node_id);
		rv = SS_CW_FAILED_BY_PEER;
	}
	rcu_read_unlock();

	if (rv == SS_CW_SUCCESS && test_bit(TWOPC_RECV_SIZES_ERR, &resource->flags))
		rv = SS_HANDSHAKE_DISCONNECT;

	return rv;
}

static bool supports_two_phase_commit(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	bool supported = true;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (connection->cstate[NOW] != C_CONNECTED)
			continue;
		if (connection->agreed_pro_version < 110) {
			supported = false;
			break;
		}
	}
	rcu_read_unlock();

	return supported;
}

static struct drbd_connection *get_first_connection(struct drbd_resource *resource)
{
	struct drbd_connection *connection = NULL;

	rcu_read_lock();
	if (!list_empty(&resource->connections)) {
		connection = first_connection(resource);
		kref_get(&connection->kref);
	}
	rcu_read_unlock();
	return connection;
}

/* That two_primaries is a connection option is one of those things of
   the past, that should be cleaned up!! it should be a resource config!
   Here is a inaccurate heuristic */
static bool multiple_primaries_allowed(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	bool allowed = false;
	struct drbd_net_conf *nc;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		nc = rcu_dereference(connection->transport.net_conf);
		if (nc && nc->two_primaries) {
			allowed = true;
			break;
		}
	}
	rcu_read_unlock();

	return allowed;
}

static enum drbd_state_rv
check_primaries_distances(struct drbd_resource *resource)
{
	struct twopc_reply *reply = &resource->twopc_reply;
	int nr_primaries = hweight64(reply->primary_nodes);
	u64 common_server;

	if (nr_primaries <= 1)
		return SS_SUCCESS;
	if (nr_primaries > 1 && !multiple_primaries_allowed(resource))
		return SS_TWO_PRIMARIES;
	/* All primaries directly connected. Good */
	if (!(reply->primary_nodes & reply->weak_nodes))
		return SS_SUCCESS;

	/* For virtualization setups with diskless hypervisors (R_PRIMARY) and one
	   or multiple storage servers (R_SECONDARY) allow live-migration between the
	   hypervisors. */
	common_server = ~reply->weak_nodes;
	if (common_server) {
		int node_id;
		/* Only allow if the new primary is diskless. See also far_away_change()
		   in drbd_receiver.c for the diskless check on the other primary */
		if ((reply->primary_nodes & NODE_MASK(resource->res_opts.node_id)) &&
		    drbd_have_local_disk(resource))
			return SS_WEAKLY_CONNECTED;

		for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
			struct drbd_connection *connection;
			struct drbd_net_conf *nc;
			bool two_primaries;

			if (!(common_server & NODE_MASK(node_id)))
				continue;
			rcu_read_lock();
			connection = drbd_connection_by_node_id(resource, node_id);
			if (!connection) {
				rcu_read_unlock();
				continue;
			}

			nc = rcu_dereference(connection->transport.net_conf);
			two_primaries = nc ? nc->two_primaries : false;
			rcu_read_unlock();

			if (!two_primaries)
				return SS_TWO_PRIMARIES;
		}

		return SS_SUCCESS;
	}
	return SS_WEAKLY_CONNECTED;
}

static enum drbd_state_rv
check_ro_cnt_and_primary(struct drbd_resource *resource)
{
	struct twopc_reply *reply = &resource->twopc_reply;
	struct drbd_connection *connection;
	enum drbd_state_rv rv = SS_SUCCESS;
	struct drbd_net_conf *nc;

	if (drbd_open_ro_count(resource) == 0)
		return rv;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		nc = rcu_dereference(connection->transport.net_conf);
		if (!nc->two_primaries &&
		    NODE_MASK(connection->peer_node_id) & reply->primary_nodes) {
			rv = SS_PRIMARY_READER;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

long twopc_retry_timeout(struct drbd_resource *resource, int retries)
{
	struct drbd_connection *connection;
	int connections = 0;
	long timeout = 0;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (connection->cstate[NOW] < C_CONNECTING)
			continue;
		connections++;
	}
	rcu_read_unlock();

	if (connections > 0) {
		if (retries > 5)
			retries = 5;
		timeout = resource->res_opts.twopc_retry_timeout *
			  HZ / 10 * connections * (1 << retries);
		timeout = get_random_u32_below(timeout);
	}
	return timeout;
}

void abort_connect(struct drbd_connection *connection)
{
	struct drbd_peer_device *peer_device;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		if (test_and_clear_bit(HOLDING_UUID_READ_LOCK, peer_device->flags))
			up_read_non_owner(&peer_device->device->uuid_sem);
		clear_bit(INITIAL_STATE_SENT, peer_device->flags);
		clear_bit(INITIAL_STATE_RECEIVED, peer_device->flags);
		clear_bit(UUIDS_RECEIVED, peer_device->flags);
		clear_bit(CURRENT_UUID_RECEIVED, peer_device->flags);
	}
	rcu_read_unlock();
}

static void twopc_phase2(struct drbd_resource *resource,
			 struct twopc_request *request,
			 const struct twopc_state *twopc,
			 u64 reach_immediately)
{
	struct drbd_connection *connection;
	u64 im;

	for_each_connection_ref(connection, im, resource) {
		u64 mask = NODE_MASK(connection->peer_node_id);

		if (!(reach_immediately & mask))
			continue;

		/* The peer will not learn the verdict, and nothing else has
		 * told the state machine that this connection is gone.
		 */
		if (conn_send_twopc_request(connection, request, twopc, NULL, 0))
			change_cstate(connection, C_NETWORK_FAILURE, CS_HARD);
	}
}

void drbd_print_cluster_wide_state_change(struct drbd_resource *resource, const char *message,
		unsigned int tid, unsigned int initiator_node_id, int target_node_id,
		union drbd_state mask, union drbd_state val)
{
	char buffer[150], *b, *end = buffer + sizeof(buffer);

	b = buffer;
	b += scnprintf(b, end - b, "%u->", initiator_node_id);
	if (target_node_id == -1)
		b += scnprintf(b, end - b, "all");
	else
		b += scnprintf(b, end - b, "%d", target_node_id);

	if (mask.role)
		b += scnprintf(b, end - b, " role( %s )", drbd_role_str(val.role));

	if (mask.peer)
		b += scnprintf(b, end - b, " peer( %s )", drbd_role_str(val.peer));

	if (mask.conn) {
		if (val.conn > C_CONNECTED)
			b += scnprintf(b, end - b, " repl( %s )", drbd_repl_str(val.conn));
		else
			b += scnprintf(b, end - b, " conn( %s )", drbd_conn_str(val.conn));
	}

	if (mask.disk)
		b += scnprintf(b, end - b, " disk( %s )", drbd_disk_str(val.disk));

	if (mask.pdsk)
		b += scnprintf(b, end - b, " pdsk( %s )", drbd_disk_str(val.pdsk));

	// Any of "susp-io( user )", "susp-io( quorum )" or "susp-io( uuid )"
	if (mask.susp)
		b += scnprintf(b, end - b, " %ssusp-io", val.susp ? "+" : "-");

	if (mask.susp_nod)
		b += scnprintf(b, end - b, " susp-io( %sno-disk )", val.susp_nod ? "+" : "-");

	if (mask.susp_fen)
		b += scnprintf(b, end - b, " susp-io( %sfencing )", val.susp_fen ? "+" : "-");

	if (mask.user_isp)
		b += scnprintf(b, end - b, " resync-susp( %suser )", val.user_isp ? "+" : "-");

	if (mask.peer_isp)
		b += scnprintf(b, end - b, " resync-susp( %speer )", val.peer_isp ? "+" : "-");

	if (mask.aftr_isp)
		b += scnprintf(b, end - b, " resync-susp( %safter dependency )",
				val.aftr_isp ? "+" : "-");

	if (!mask.i)
		b += scnprintf(b, end - b, " empty");

	drbd_info(resource, "%s %u: %s\n", message, tid, buffer);
}

/**
 * change_cluster_wide_state  -  Cluster-wide two-phase commit
 * @change: The callback function that does the actual state change.
 * @context: State change context.
 * @tag: State change tag to print in status messages.
 *
 * Perform a two-phase commit transaction among all (reachable) nodes in the
 * cluster.  In our transaction model, the initiator of a transaction is also
 * the coordinator.
 *
 * In phase one of the transaction, the coordinator sends all nodes in the
 * cluster a P_TWOPC_PREPARE packet.  Each node replies with either P_TWOPC_YES
 * if it consents or with P_TWOPC_NO if it denies the transaction.  Once all
 * replies have been received, the coordinator sends all nodes in the cluster a
 * P_TWOPC_COMMIT or P_TWOPC_ABORT packet to finish the transaction.
 *
 * When a node in the cluster is busy with another transaction, it replies with
 * P_TWOPC_NO.  The coordinator is then responsible for retrying the
 * transaction.
 *
 * Since a cluster is not guaranteed to always be fully connected, some nodes
 * will not be directly reachable from other nodes.  In order to still reach
 * all nodes in the cluster, participants will forward requests to nodes which
 * haven't received the request yet:
 *
 * The nodes_to_reach field in requests indicates which nodes have received the
 * request already.  Before forwarding a request to a peer, a node removes
 * itself from nodes_to_reach; it then sends the request to all directly
 * connected nodes in nodes_to_reach.
 *
 * If there are redundant paths in the cluster, requests will reach some nodes
 * more than once.  Nodes remember when they are taking part in a transaction;
 * they detect duplicate requests and reply to them with P_TWOPC_YES packets.
 * (Transactions are identified by the node id of the initiator and a random,
 * unique-enough transaction identifier.)
 *
 * A configurable timeout determines how long a coordinator or participant will
 * wait for a transaction to finish.  A transaction that times out is assumed
 * to have aborted.
 */
static enum drbd_state_rv
change_cluster_wide_state(bool (*change)(struct change_context *, enum change_phase),
			  struct change_context *context, const char *tag)
{
	struct drbd_resource *resource = context->resource;
	unsigned long irq_flags;
	struct twopc_request request;
	struct twopc_reply *reply = &resource->twopc_reply;
	struct twopc_state twopc;
	struct drbd_connection *connection, *target_connection = NULL;
	enum drbd_state_rv rv;
	u64 reach_immediately;
	int retries = 1;
	unsigned long start_time;
	bool have_peers, prepared_peers;

	begin_state_change(resource, &irq_flags, context->flags | CS_LOCAL_ONLY);
	resource->state_change_err_str = context->err_str;

	if (local_state_change(context->flags)) {
		/* Not a cluster-wide state change. */
		change(context, PH_LOCAL_COMMIT);
		return end_state_change(resource, &irq_flags, tag);
	} else {
		if (!change(context, PH_PREPARE)) {
			/* Not a cluster-wide state change. */
			return end_state_change(resource, &irq_flags, tag);
		}
		rv = try_state_change(resource);
		if (rv != SS_SUCCESS) {
			/* Failure or nothing to do. */
			/* abort_state_change(resource, &irq_flags); */
			if (rv == SS_NOTHING_TO_DO)
				resource->state_change_flags &= ~CS_VERBOSE;
			return __end_state_change(resource, &irq_flags, rv, tag);
		}
		/* Really a cluster-wide state change. */
	}

	if (!supports_two_phase_commit(resource)) {
		connection = get_first_connection(resource);
		rv = SS_SUCCESS;
		if (connection) {
			kref_debug_get(&connection->kref_debug, 6);
			rv = change_peer_state(connection, context->vnr, context->mask, context->val, &irq_flags);
			kref_debug_put(&connection->kref_debug, 6);
			kref_put(&connection->kref, drbd_destroy_connection);
		}
		if (rv >= SS_SUCCESS)
			change(context, PH_84_COMMIT);
		return __end_state_change(resource, &irq_flags, rv, tag);
	}

	if (!expect(resource, context->flags & CS_SERIALIZE || context->mask.i == 0)) {
		rv = SS_CW_FAILED_BY_PEER;
		return __end_state_change(resource, &irq_flags, rv, tag);
	}

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (!expect(connection, current != connection->receiver.task)) {
			rcu_read_unlock();
			BUG();
		}
	}
	rcu_read_unlock();

retry:
	if (current == resource->worker.task && resource->remote_state_change)
		return __end_state_change(resource, &irq_flags, SS_CONCURRENT_ST_CHG, tag);

	complete_remote_state_change(resource, &irq_flags);
	start_time = jiffies;
	resource->state_change_err_str = context->err_str;

	*reply = (struct twopc_reply) { 0 };

	reach_immediately = directly_connected_nodes(resource, NOW);
	if (context->target_node_id != -1) {
		struct drbd_connection *connection;

		/* Fail if the target node is no longer directly reachable. */
		connection = drbd_get_connection_by_node_id(resource, context->target_node_id);
		if (!connection) {
			rv = SS_NEED_CONNECTION;
			return __end_state_change(resource, &irq_flags, rv, tag);
		}
		kref_debug_get(&connection->kref_debug, 8);

		if (!(connection->cstate[NOW] == C_CONNECTED ||
		      (connection->cstate[NOW] == C_CONNECTING &&
		       context->mask.conn == conn_MASK &&
		       context->val.conn == C_CONNECTED))) {
			rv = SS_NEED_CONNECTION;

			kref_debug_put(&connection->kref_debug, 8);
			kref_put(&connection->kref, drbd_destroy_connection);
			return __end_state_change(resource, &irq_flags, rv, tag);
		}
		target_connection = connection;

		/* For connect transactions, add the target node id. */
		reach_immediately |= NODE_MASK(context->target_node_id);
	}

	do
		reply->tid = get_random_u32();
	while (!reply->tid);

	clear_bit(TWOPC_RECV_SIZES_ERR, &resource->flags);
	request.tid = reply->tid;
	request.initiator_node_id = resource->res_opts.node_id;
	request.target_node_id = context->target_node_id;
	request.nodes_to_reach = ~(reach_immediately | NODE_MASK(resource->res_opts.node_id));
	request.vnr = context->vnr;
	request.cmd = P_TWOPC_PREPARE;
	request.flags = TWOPC_HAS_REACHABLE;

	resource->twopc.type = TWOPC_STATE_CHANGE;
	resource->twopc.state_change.mask = context->mask;
	resource->twopc.state_change.val = context->val;
	resource->twopc.state_change.primary_nodes = 0;
	resource->twopc.state_change.reachable_nodes = 0;
	resource->twopc_parent_nodes = 0;
	resource->remote_state_change = true;

	drbd_print_cluster_wide_state_change(resource, "Preparing cluster-wide state change",
			request.tid, resource->res_opts.node_id, context->target_node_id,
			context->mask, context->val);

	reply->initiator_node_id = resource->res_opts.node_id;
	reply->target_node_id = context->target_node_id;

	reply->reachable_nodes = directly_connected_nodes(resource, NOW) |
				       NODE_MASK(resource->res_opts.node_id);
	if (context->mask.conn == conn_MASK && context->val.conn == C_CONNECTED) {
		reply->reachable_nodes |= NODE_MASK(context->target_node_id);
		reply->target_reachable_nodes = reply->reachable_nodes;
		reply->is_connect = 1;
		drbd_init_connect_state(target_connection);
	} else if (context->mask.conn == conn_MASK && context->val.conn == C_DISCONNECTING) {
		reply->target_reachable_nodes = NODE_MASK(context->target_node_id);
		reply->reachable_nodes &= ~reply->target_reachable_nodes;
		reply->is_disconnect = 1;
	} else {
		reply->target_reachable_nodes = reply->reachable_nodes;
	}

	D_ASSERT(resource, !test_bit(TWOPC_WORK_PENDING, &resource->flags));
	begin_remote_state_change(resource, &irq_flags);
	rv = __cluster_wide_request(resource, &request, reach_immediately, NULL, 0);

	/* Some peers may have accepted the P_TWOPC_PREPARE even if the change
	 * as a whole fails below; remember so that we abort it on them.
	 */
	prepared_peers = rv == SS_CW_SUCCESS;

	/* If we are changing state attached to a particular connection then we
	 * expect that connection to remain connected. A failure to send
	 * P_TWOPC_PREPARE on that connection is a failure for the whole
	 * cluster-wide state change. */
	if (target_connection && !test_bit(TWOPC_PREPARED, &target_connection->flags))
		rv = SS_NEED_CONNECTION;

	have_peers = rv == SS_CW_SUCCESS;
	if (have_peers) {
		long t;

		if (context->mask.conn == conn_MASK && context->val.conn == C_CONNECTED &&
		    target_connection->agreed_pro_version >= 118)
			conn_connect2(target_connection);

		if (context->flags & CS_NO_SIGNALS)
			t = wait_event_timeout(resource->state_wait,
					       cluster_wide_reply_ready(resource),
					       twopc_timeout(resource));
		else
			t = wait_event_interruptible_timeout(resource->state_wait,
							     cluster_wide_reply_ready(resource),
							     twopc_timeout(resource));
		if (t > 0)
			rv = get_cluster_wide_reply(resource, context);
		else
			rv = t == 0 ? SS_TIMEOUT : SS_INTERRUPTED;

		/* while waiting for the replies, reach_immediately might have changed. */
		reach_immediately = directly_connected_nodes(resource, NOW);
		if (target_connection && target_connection->cstate[NOW] == C_CONNECTING)
			reach_immediately |= NODE_MASK(context->target_node_id);

		request.nodes_to_reach =
			~(reach_immediately | NODE_MASK(resource->res_opts.node_id));

		if (rv == SS_CW_SUCCESS) {
			u64 directly_reachable = reach_immediately |
				NODE_MASK(resource->res_opts.node_id);

			if (context->mask.conn == conn_MASK && context->val.conn == C_DISCONNECTING)
				directly_reachable &= ~NODE_MASK(context->target_node_id);

			if ((context->mask.role == role_MASK && context->val.role == R_PRIMARY) ||
			    (context->mask.role != role_MASK && resource->role[NOW] == R_PRIMARY)) {
				reply->primary_nodes |= NODE_MASK(resource->res_opts.node_id);
				if (drbd_res_data_accessible(resource))
					reply->weak_nodes |= ~directly_reachable;
			}

			/*
			 * When a node is Primary and has access to UpToDate data, it sets
			 * weak_nodes to the mask of those it is not connected to. This includes the
			 * bits for nodes which are not configured, so will always have some set
			 * bits. Thus if there is a Primary node and no bits are set in weak_nodes,
			 * the Primary cannot have access to UpToDate data.
			 */
			if (reply->primary_nodes && !reply->weak_nodes)
				request.flags |= TWOPC_PRI_INCAPABLE;

			drbd_info(resource, "State change %u: primary_nodes=%lX, weak_nodes=%lX\n",
				  reply->tid, (unsigned long)reply->primary_nodes,
				  (unsigned long)reply->weak_nodes);

			if ((context->mask.role == role_MASK && context->val.role == R_PRIMARY) ||
			    (context->mask.conn == conn_MASK && context->val.conn == C_CONNECTED))
				rv = check_primaries_distances(resource);

			if (rv >= SS_SUCCESS &&
			    context->mask.conn == conn_MASK && context->val.conn == C_CONNECTED)
				rv = check_ro_cnt_and_primary(resource);

			if (!(context->mask.conn == conn_MASK && context->val.conn == C_DISCONNECTING) ||
			    (reply->reachable_nodes & reply->target_reachable_nodes)) {
				/* The cluster is still connected after this
				 * transaction: either this transaction does
				 * not disconnect a connection, or there are
				 * redundant connections.  */

				u64 m;

				m = reply->reachable_nodes | reply->target_reachable_nodes;
				reply->reachable_nodes = m;
				reply->target_reachable_nodes = m;
			} else {
				rcu_read_lock();
				for_each_connection_rcu(connection, resource) {
					int node_id = connection->peer_node_id;

					if (node_id == context->target_node_id) {
						drbd_info(connection, "Cluster is now split\n");
						break;
					}
				}
				rcu_read_unlock();
			}

			resource->twopc.state_change.primary_nodes = reply->primary_nodes;
			resource->twopc.state_change.reachable_nodes =
				reply->target_reachable_nodes;
		}

		/* On the state return codes below the peer never gave a verdict, so
		 * no initial state is on its way and waiting for it is a stall.
		 */
		if (context->mask.conn == conn_MASK && context->val.conn == C_CONNECTED &&
		    target_connection->agreed_pro_version >= 118 &&
		    rv != SS_TIMEOUT && rv != SS_INTERRUPTED && rv != SS_CONCURRENT_ST_CHG) {
			wait_initial_states_received(target_connection);

			if (rv >= SS_SUCCESS && test_bit(TWOPC_RECV_SIZES_ERR, &resource->flags))
				rv = SS_HANDSHAKE_DISCONNECT;
		}
	}

	/* Phase 2 may go out after this transaction has ended locally, when
	 * another one may already have reused resource->twopc.
	 */
	twopc = resource->twopc;
	request.cmd = rv >= SS_SUCCESS ? P_TWOPC_COMMIT : P_TWOPC_ABORT;
	if (rv < SS_SUCCESS && target_connection)
		abort_connect(target_connection);

	if ((rv == SS_TIMEOUT || rv == SS_CONCURRENT_ST_CHG) &&
	    !(context->flags & CS_DONT_RETRY)) {
		long timeout = twopc_retry_timeout(resource, retries++);

		drbd_info(resource, "Retrying cluster-wide state change after %ums\n",
			  jiffies_to_msecs(timeout));
		if (have_peers)
			twopc_phase2(resource, &request, &twopc, reach_immediately);
		if (target_connection) {
			kref_debug_put(&target_connection->kref_debug, 8);
			kref_put(&target_connection->kref, drbd_destroy_connection);
			target_connection = NULL;
		}
		clear_remote_state_change(resource);
		schedule_timeout_interruptible(timeout);
		end_remote_state_change(resource, &irq_flags, context->flags | CS_TWOPC);
		goto retry;
	}

	if (rv >= SS_SUCCESS)
		drbd_info(resource, "Committing cluster-wide state change %u (%ums)\n",
			  request.tid,
			  jiffies_to_msecs(jiffies - start_time));
	else
		drbd_info(resource, "Aborting cluster-wide state change %u (%ums) rv = %d\n",
			  request.tid,
			  jiffies_to_msecs(jiffies - start_time),
			  rv);

	if (have_peers && context->change_local_state_last) {
		set_bit(TWOPC_STATE_CHANGE_PENDING, &resource->flags);
		twopc_phase2(resource, &request, &twopc, reach_immediately);
	}

	end_remote_state_change(resource, &irq_flags, context->flags | CS_TWOPC);
	clear_bit(TWOPC_STATE_CHANGE_PENDING, &resource->flags);
	if (rv >= SS_SUCCESS) {
		bool disconnect = have_peers && target_connection &&
			context->mask.conn == conn_MASK && context->val.conn == C_DISCONNECTING;

		/* Set before the commit stops the receiver, see conn_disconnect() */
		if (disconnect)
			set_bit(WAIT_FOR_PEER_CLOSE, &target_connection->flags);
		change(context, PH_COMMIT);
		rv = end_state_change(resource, &irq_flags, tag);
		if (rv < SS_SUCCESS) {
			drbd_err(resource, "FATAL: Local commit of already committed %u failed!\n",
				 request.tid);
			if (disconnect)
				clear_bit(WAIT_FOR_PEER_CLOSE, &target_connection->flags);
		}
	} else {
		abort_state_change(resource, &irq_flags);
	}

	if (have_peers && !context->change_local_state_last)
		twopc_phase2(resource, &request, &twopc, reach_immediately);

	/* If peers accepted the prepare but the connection the change is
	 * attached to did not (rv == SS_NEED_CONNECTION), have_peers is false
	 * and the verdict was not sent above. request.cmd is P_TWOPC_ABORT in
	 * that case; tell the peers that did prepare to abort now. Otherwise
	 * they hold the transaction until their twopc-timeout and reject every
	 * other cluster-wide state change in the meantime.
	 */
	if (!have_peers && prepared_peers)
		twopc_phase2(resource, &request, &twopc, reach_immediately);

	if (target_connection) {
		kref_debug_put(&target_connection->kref_debug, 8);
		kref_put(&target_connection->kref, drbd_destroy_connection);
	}
	return rv;
}

/* Which participants of a size transaction are expected to have a disk, as far
 * as this node can tell: itself, and every configured peer this node keeps a
 * bitmap for, connected or not.  A peer configured with "bitmap no" is a client
 * by intent.  Anything less certain counts: a peer with a bitmap that is
 * detached or not connected, and a participant this node has no peer device
 * for, since nothing here says it is a client.
 */
static u64 diskful_participants(struct drbd_device *device, u64 reachable_nodes)
{
	struct drbd_resource *resource = device->resource;
	struct drbd_peer_device *peer_device;
	u64 known = NODE_MASK(resource->res_opts.node_id);
	u64 diskful = known;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		known |= NODE_MASK(peer_device->node_id);
		if (want_bitmap(peer_device))
			diskful |= NODE_MASK(peer_device->node_id);
	}
	rcu_read_unlock();

	return diskful | (reachable_nodes & ~known);
}

/* A size change nobody asked for reports its progress as debug detail: on a
 * node with thousands of volumes, one prepare and one abort per volume is what
 * a connect storm would otherwise leave in the log for changing nothing.  What
 * it does change is logged either way.
 */
#define size_change_info(automatic, device, fmt, args...) do {		\
	if (automatic)							\
		dynamic_drbd_dbg(device, fmt, ## args);			\
	else								\
		drbd_info(device, fmt, ## args);			\
} while (0)

/* automatic: this is drbd_auto_grow(), not an administrative resize.  Commit
 * only what every participant applies, keep the log quiet, and leave a
 * transaction that could not be run to the next arming edge.
 */
enum determine_dev_size
change_cluster_wide_device_size(struct drbd_device *device,
				sector_t local_max_size,
				uint64_t new_user_size,
				enum dds_flags dds_flags,
				bool automatic,
				struct drbd_resize_parms *rs)
{
	struct drbd_resource *resource = device->resource;
	struct twopc_reply *reply = &resource->twopc_reply;
	struct twopc_request request;
	unsigned long start_time;
	unsigned long irq_flags;
	enum drbd_state_rv rv;
	enum determine_dev_size dd;
	u64 reach_immediately;
	bool have_peers, commit_it, implicit_shrink = false;
	sector_t new_size = 0;
	int retries = 1;

retry:
	rv = drbd_support_2pc_resize(resource);
	if (rv < SS_SUCCESS)
		return DS_2PC_NOT_SUPPORTED;

	state_change_lock(resource, &irq_flags, CS_VERBOSE | CS_LOCAL_ONLY);
	rcu_read_lock();
	complete_remote_state_change(resource, &irq_flags);
	start_time = jiffies;
	reach_immediately = directly_connected_nodes(resource, NOW);

	*reply = (struct twopc_reply) { 0 };
	reply->vnr = device->vnr;

	do
		reply->tid = get_random_u32();
	while (!reply->tid);

	clear_bit(TWOPC_RECV_SIZES_ERR, &resource->flags);
	request.tid = reply->tid;
	request.initiator_node_id = resource->res_opts.node_id;
	request.target_node_id = -1;
	request.nodes_to_reach = ~(reach_immediately | NODE_MASK(resource->res_opts.node_id));
	request.vnr = device->vnr;
	request.cmd = P_TWOPC_PREP_RSZ;
	request.flags = 0;
	resource->twopc.type = TWOPC_RESIZE;
	resource->twopc.resize.dds_flags = dds_flags;
	resource->twopc.resize.user_size = new_user_size;
	resource->twopc.resize.diskful_primary_nodes = 0;
	resource->twopc.resize.new_size = 0;
	resource->twopc_parent_nodes = 0;
	resource->remote_state_change = true;

	reply->initiator_node_id = resource->res_opts.node_id;
	reply->target_node_id = -1;
	reply->max_possible_size = local_max_size;
	reply->reachable_nodes = reach_immediately | NODE_MASK(resource->res_opts.node_id);
	reply->target_reachable_nodes = reply->reachable_nodes;
	reply->common_reachable_nodes = reply->reachable_nodes;
	if (resource->role[NOW] == R_PRIMARY)
		reply->diskful_primary_nodes = NODE_MASK(resource->res_opts.node_id);
	rcu_read_unlock();
	state_change_unlock(resource, &irq_flags);

	size_change_info(automatic, device, "Preparing cluster-wide size change %u "
		  "(local_max_size = %llu KB, user_cap = %llu KB)\n",
		  request.tid,
		  (unsigned long long)local_max_size >> 1,
		  (unsigned long long)new_user_size >> 1);

	rv = __cluster_wide_request(resource, &request, reach_immediately, NULL, 0);

	have_peers = rv == SS_CW_SUCCESS;
	if (have_peers) {
		if (wait_event_timeout(resource->state_wait,
				       cluster_wide_reply_ready(resource),
				       twopc_timeout(resource)))
			rv = get_cluster_wide_reply(resource, NULL);
		else
			rv = SS_TIMEOUT;

		if (!automatic && (rv == SS_TIMEOUT || rv == SS_CONCURRENT_ST_CHG)) {
			long timeout = twopc_retry_timeout(resource, retries++);

			drbd_info(device, "Retrying cluster-wide size change after %ums\n",
				  jiffies_to_msecs(timeout));

			request.cmd = P_TWOPC_ABORT;
			twopc_phase2(resource, &request, &resource->twopc, reach_immediately);

			clear_remote_state_change(resource);
			schedule_timeout_interruptible(timeout);
			goto retry;
		}
	}

	if (rv >= SS_SUCCESS) {
		new_size = drbd_new_dev_size(device, reply->max_possible_size,
						new_user_size, dds_flags | DDSF_2PC);
		commit_it = new_size != get_capacity(device->vdisk);

		if (commit_it && new_size < get_capacity(device->vdisk) &&
		    new_size != new_user_size) {
			/* Nobody asked for a volume this small: some participant
			 * has less space than the cluster agreed on, and taking
			 * that as the new size would truncate a volume that may
			 * be in use.  drbd_new_dev_size() returns a requested
			 * size when it fits, so this also covers a --size the
			 * cluster can not serve.  Shrinking stays an explicit --size.
			 */
			drbd_err(device, "Not shrinking to %llu sectors: a participant lost space and no --size asked for that\n",
				 (unsigned long long)new_size);
			commit_it = false;
			implicit_shrink = true;
		}

		if (commit_it && automatic) {
			u64 need = diskful_participants(device, reply->reachable_nodes);

			/* A node that can not see the whole cluster derives
			 * the size again on apply, and one from before that
			 * took DDSF_2PC there keeps the size it had.  A diskless
			 * one takes the agreed size as it is, on every version,
			 * so what a client sees decides no size.
			 */
			if ((reply->common_reachable_nodes & need) != need) {
				dynamic_drbd_dbg(device, "Not growing: of 0x%llx only 0x%llx are seen by every node\n",
					  (unsigned long long)need,
					  (unsigned long long)reply->common_reachable_nodes);
				commit_it = false;
				/* This is about the cluster's connectivity, not
				 * about its space: it can heal between nodes
				 * this one sees nothing of, so let the next
				 * arming edge ask again.
				 */
				device->auto_grow_asked = 0;
			}
		}

		if (commit_it) {
			resource->twopc.resize.new_size = new_size;
			resource->twopc.resize.diskful_primary_nodes = reply->diskful_primary_nodes;
			drbd_info(device, "Committing cluster-wide size change %u (%ums)\n",
				  request.tid,
				  jiffies_to_msecs(jiffies - start_time));
		} else {
			size_change_info(automatic, device, "Aborting cluster-wide size change %u (%ums) size unchanged\n",
				  request.tid,
				  jiffies_to_msecs(jiffies - start_time));
		}
	} else {
		commit_it = false;
		size_change_info(automatic, device, "Aborting cluster-wide size change %u (%ums) rv = %d\n",
			  request.tid,
			  jiffies_to_msecs(jiffies - start_time),
			  rv);
	}

	request.cmd = commit_it ? P_TWOPC_COMMIT : P_TWOPC_ABORT;
	if (have_peers) {
		/* Drain before the COMMIT, so that the size change normally
		 * starts with no request in flight; drbd_determine_dev_size()
		 * does not drain again. Reads too: this is not a receiver.
		 * Not earlier: a request sent during the prepare phase sits
		 * behind the prepare on the peer's data socket and is answered
		 * once that receiver has replied, so this drain covers it, and
		 * a transaction that does not commit freezes nothing.
		 */
		if (commit_it) {
			write_lock_irq(&resource->state_rwlock);
			twopc_suspend_io(device);
			write_unlock_irq(&resource->state_rwlock);
			twopc_drain_io(device, READ_AND_WRITE);
		}
		twopc_phase2(resource, &request, &resource->twopc, reach_immediately);
	}

	if (commit_it) {
		struct twopc_resize *tr = &resource->twopc.resize;

		tr->diskful_primary_nodes = reply->diskful_primary_nodes;
		tr->new_size = new_size;
		tr->dds_flags = dds_flags;
		tr->user_size = new_user_size;

		dd = drbd_commit_size_change(device, rs, reach_immediately);
	} else {
		if (rv == SS_CW_FAILED_BY_PEER)
			dd = DS_2PC_NOT_SUPPORTED;
		else if (implicit_shrink)
			dd = DS_ERROR_SHRINK;
		else if (rv >= SS_SUCCESS)
			dd = DS_UNCHANGED;
		else
			dd = DS_2PC_ERR;
	}

	clear_remote_state_change(resource);
	return dd;
}
#undef size_change_info

static enum drbd_packet reply_cmd_from(enum drbd_state_rv rv)
{
	if (rv >= SS_SUCCESS)
		return P_TWOPC_YES;
	if (rv == SS_CONCURRENT_ST_CHG || rv == SS_HANDSHAKE_RETRY)
		return P_TWOPC_RETRY;
	return P_TWOPC_NO;
}

/* The reply answers one transaction: from_work, the one that set
 * TWOPC_WORK_PENDING; otherwise tid.  A cmd of 0 derives the verdict here.
 */
static void twopc_end_nested(struct drbd_resource *resource, unsigned int tid,
			     enum drbd_packet cmd, bool from_work)
{
	struct drbd_connection *twopc_parent;
	u64 im;
	struct twopc_reply twopc_reply;
	u64 twopc_parent_nodes = 0;

	write_lock_irq(&resource->state_rwlock);
	if (from_work) {
		if (!test_and_clear_bit(TWOPC_WORK_PENDING, &resource->flags))
			goto out_unlock;
	} else if (resource->twopc_reply.tid != tid) {
		goto out_unlock;
	}
	if (cmd == 0)
		cmd = reply_cmd_from(get_cluster_wide_reply(resource, NULL));
	twopc_reply = resource->twopc_reply;
	/* Only send replies if we are in a twopc and have not yet sent replies. */
	if (twopc_reply.tid && resource->twopc_prepare_reply_cmd == 0) {
		resource->twopc_prepare_reply_cmd = cmd;
		twopc_parent_nodes = resource->twopc_parent_nodes;
	}
	write_unlock_irq(&resource->state_rwlock);

	if (!twopc_reply.tid)
		return;

	for_each_connection_ref(twopc_parent, im, resource) {
		if (!(twopc_parent_nodes & NODE_MASK(twopc_parent->peer_node_id)))
			continue;

		if (twopc_reply.is_disconnect)
			set_bit(DISCONNECT_EXPECTED, &twopc_parent->flags);

		dynamic_drbd_dbg(twopc_parent, "Nested state change %u result: %s\n",
			   twopc_reply.tid, drbd_packet_name(cmd));

		drbd_send_twopc_reply(twopc_parent, cmd, &twopc_reply);
	}
	wake_up_all(&resource->twopc_wait);
	return;

out_unlock:
	write_unlock_irq(&resource->state_rwlock);
}

void nested_twopc_work(struct work_struct *work)
{
	struct drbd_resource *resource =
		container_of(work, struct drbd_resource, twopc_work);

	twopc_end_nested(resource, 0, 0, true);
	kref_put(&resource->kref, drbd_destroy_resource);
}

void drbd_maybe_cluster_wide_reply(struct drbd_resource *resource)
{
	lockdep_assert_held(&resource->state_rwlock);

	/* Until this node forwarded the prepare, none of its children is
	 * prepared, and cluster_wide_reply_ready() would vacuously answer YES
	 * for a transaction this node has not even evaluated yet.
	 * nested_twopc_request() re-derives the reply once it is clear.
	 */
	if (!resource->remote_state_change || test_bit(TWOPC_PREPARING, &resource->flags) ||
	    !cluster_wide_reply_ready(resource))
		return;

	if (resource->twopc_reply.initiator_node_id == resource->res_opts.node_id) {
		wake_up_all(&resource->state_wait);
		return;
	}

	/* The reply to this transaction went out already. */
	if (resource->twopc_prepare_reply_cmd)
		return;

	if (test_and_set_bit(TWOPC_WORK_PENDING, &resource->flags))
		return;

	kref_get(&resource->kref);
	if (!schedule_work(&resource->twopc_work)) {
		/* Still queued from a transaction that ended before it ran; that
		 * instance's reference covers this reply as well.
		 */
		kref_put(&resource->kref, drbd_destroy_resource);
	}
}

enum drbd_state_rv
nested_twopc_request(struct drbd_resource *resource, struct twopc_request *request,
		     const u8 *fwd, unsigned int fwd_size)
{
	u64 nodes_to_reach, reach_immediately;
	enum drbd_packet cmd = request->cmd;
	enum drbd_state_rv rv;
	bool have_peers;

	write_lock_irq(&resource->state_rwlock);
	nodes_to_reach = request->nodes_to_reach;
	reach_immediately = directly_connected_nodes(resource, NOW) & nodes_to_reach;
	nodes_to_reach &= ~(reach_immediately | NODE_MASK(resource->res_opts.node_id));
	request->nodes_to_reach = nodes_to_reach;
	write_unlock_irq(&resource->state_rwlock);

	rv = __cluster_wide_request(resource, request, reach_immediately, fwd, fwd_size);
	have_peers = rv == SS_CW_SUCCESS;
	if (cmd == P_TWOPC_PREPARE || cmd == P_TWOPC_PREP_RSZ) {
		write_lock_irq(&resource->state_rwlock);
		/* The flag may belong to a later transaction already */
		if (resource->twopc_reply.tid == request->tid)
			clear_bit(TWOPC_PREPARING, &resource->flags);
		write_unlock_irq(&resource->state_rwlock);

		if (rv < SS_SUCCESS) {
			twopc_end_nested(resource, request->tid, P_TWOPC_NO, false);
		} else if (!have_peers && cluster_wide_reply_ready(resource)) {
			/* no nested nodes */
			twopc_end_nested(resource, request->tid, 0, false);
		} else if (have_peers) {
			/* A peer that dropped between the reachability check above and
			 * its prepare produces no further event to re-derive on.
			 */
			write_lock_irq(&resource->state_rwlock);
			drbd_maybe_cluster_wide_reply(resource);
			write_unlock_irq(&resource->state_rwlock);
		}
	}
	return rv;
}

static bool has_up_to_date_peer_disks(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;

	for_each_peer_device(peer_device, device)
		if (peer_device->disk_state[NEW] == D_UP_TO_DATE)
			return true;
	return false;
}

static void disconnect_where_resync_target(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;

	for_each_peer_device(peer_device, device)
		if (is_sync_target_state(peer_device, NEW))
			__change_cstate(peer_device->connection, C_TEAR_DOWN);
}

static bool do_change_role(struct change_context *context, enum change_phase phase)
{
	struct drbd_resource *resource = context->resource;
	enum drbd_role role = context->val.role;
	int flags = context->flags;
	struct drbd_device *device;
	int vnr;

	resource->role[NEW] = role;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		if (role == R_PRIMARY && (flags & CS_FP_LOCAL_UP_TO_DATE)) {
			if (device->disk_state[NEW] < D_UP_TO_DATE &&
			    device->disk_state[NEW] >= D_INCONSISTENT &&
			    !has_up_to_date_peer_disks(device)) {
				device->disk_state[NEW] = D_UP_TO_DATE;
				/* adding it to the context so that it gets sent to the peers */
				context->mask.disk |= disk_MASK;
				context->val.disk |= D_UP_TO_DATE;
				disconnect_where_resync_target(device);
			}
		}

		if (role == R_PRIMARY && (flags & CS_FP_OUTDATE_PEERS)) {
			struct drbd_peer_device *peer_device;

			for_each_peer_device_rcu(peer_device, device) {
				if (peer_device->disk_state[NEW] == D_UNKNOWN)
					__change_peer_disk_state(peer_device, D_OUTDATED);
			}
		}

		if (role == R_PRIMARY && phase == PH_COMMIT) {
			u64 reachable_nodes = resource->twopc_reply.reachable_nodes;
			struct drbd_peer_device *peer_device;

			for_each_peer_device_rcu(peer_device, device) {
				if (NODE_MASK(peer_device->node_id) & reachable_nodes &&
				    peer_device->disk_state[NEW] == D_UNKNOWN &&
				    want_bitmap(peer_device))
					__change_peer_disk_state(peer_device, D_OUTDATED);
			}
		}
	}
	rcu_read_unlock();

	return phase != PH_PREPARE ||
		context->resource->role[NOW] != context->val.role;
}

enum drbd_state_rv change_role(struct drbd_resource *resource,
			       enum drbd_role role,
			       enum chg_state_flags flags,
			       const char *tag,
			       const char **err_str)
{
	struct change_context role_context = {
		.resource = resource,
		.vnr = -1,
		.mask = { { .role = role_MASK } },
		.val = { { .role = role } },
		.target_node_id = -1,
		.flags = flags | CS_SERIALIZE,
		.err_str = err_str,
	};
	enum drbd_state_rv rv;
	bool got_state_sem = false;

	if (role == R_SECONDARY) {
		if (!(flags & CS_ALREADY_SERIALIZED)) {
			down(&resource->state_sem);
			got_state_sem = true;
			role_context.flags |= CS_ALREADY_SERIALIZED;
		}
		role_context.change_local_state_last = true;
	}
	rv = change_cluster_wide_state(do_change_role, &role_context, tag);
	if (got_state_sem)
		up(&resource->state_sem);
	return rv;
}

void __change_io_susp_user(struct drbd_resource *resource, bool value)
{
	resource->susp_user[NEW] = value;
}

enum drbd_state_rv change_io_susp_user(struct drbd_resource *resource,
				       bool value,
				       enum chg_state_flags flags)
{
	unsigned long irq_flags;

	begin_state_change(resource, &irq_flags, flags);
	__change_io_susp_user(resource, value);
	return end_state_change(resource, &irq_flags, value ? "suspend-io" : "resume-io");
}

void __change_io_susp_no_data(struct drbd_resource *resource, bool value)
{
	resource->susp_nod[NEW] = value;
}

void __change_io_susp_fencing(struct drbd_connection *connection, bool value)
{
	connection->susp_fen[NEW] = value;
}

void __change_io_susp_quorum(struct drbd_resource *resource, bool value)
{
	resource->susp_quorum[NEW] = value;
}

void __change_disk_state(struct drbd_device *device, enum drbd_disk_state disk_state)
{
	device->disk_state[NEW] = disk_state;
}

void __downgrade_disk_states(struct drbd_resource *resource, enum drbd_disk_state disk_state)
{
	struct drbd_device *device;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		if (device->disk_state[NEW] > disk_state)
			__change_disk_state(device, disk_state);
	}
	rcu_read_unlock();
}

void __outdate_myself(struct drbd_resource *resource)
{
	struct drbd_device *device;
	int vnr;

	idr_for_each_entry(&resource->devices, device, vnr) {
		if (device->disk_state[NOW] > D_OUTDATED)
			__change_disk_state(device, D_OUTDATED);
	}
}

static bool device_has_connected_peer_devices(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;

	for_each_peer_device(peer_device, device)
		if (peer_device->repl_state[NOW] >= L_ESTABLISHED)
			return true;
	return false;
}

static bool device_has_peer_devices_with_disk(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool rv = false;

	for_each_peer_device(peer_device, device) {
		if (peer_device->connection->cstate[NOW] == C_CONNECTED) {
			/* We expect to receive up-to-date UUIDs soon.
			   To avoid a race in receive_state, "clear" uuids while
			   holding state_rwlock. I.e. atomic with the state change */
			clear_bit(UUIDS_RECEIVED, peer_device->flags);
			if (peer_device->disk_state[NOW] > D_DISKLESS)
				rv = true;
		}
	}

	return rv;
}

static void restore_outdated_in_pdsk(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;

	if (!get_ldev_if_state(device, D_ATTACHING))
		return;

	for_each_peer_device(peer_device, device) {
		int node_id = peer_device->connection->peer_node_id;
		struct drbd_peer_md *peer_md = &device->ldev->md.peers[node_id];

		if (test_bit(__MDF_PEER_OUTDATED, &peer_md->flags) &&
		    peer_device->disk_state[NEW] == D_UNKNOWN)
			__change_peer_disk_state(peer_device, D_OUTDATED);
	}

	put_ldev(device);
}

static bool do_twopc_after_lost_peer(struct change_context *context, enum change_phase phase)
{
	struct drbd_resource *resource = context->resource;
	struct twopc_reply *reply = &resource->twopc_reply;
	u64 directly_reachable = directly_connected_nodes(resource, NEW) |
		NODE_MASK(resource->res_opts.node_id);
	bool pri_incapable = reply->primary_nodes && !reply->weak_nodes; /* TWOPC_PRI_INCAPABLE */

	if (phase == PH_COMMIT && (reply->primary_nodes & ~directly_reachable && !pri_incapable)) {
		__outdate_myself(resource);
	} else {
		struct drbd_device *device;
		int vnr;

		idr_for_each_entry(&resource->devices, device, vnr) {
			if (device->disk_state[NOW] != D_CONSISTENT ||
			    !may_return_to_up_to_date(device, NOW))
				continue;
			/* Stage the optimistic UpToDate at PH_PREPARE even while the
			 * reconcile hold is active: it keeps the twopc non-empty so it
			 * reaches PH_COMMIT, where primary_nodes is known and the outdate
			 * branch above can fire.  At PH_COMMIT the hold is honored, so a
			 * held survivor commits no change and stays D_CONSISTENT.
			 */
			if (phase == PH_PREPARE || !reconcile_hold_active(device))
				__change_disk_state(device, D_UP_TO_DATE);
		}
	}

	return phase != PH_PREPARE || reply->reachable_nodes != NODE_MASK(resource->res_opts.node_id);
}

static enum drbd_state_rv twopc_after_lost_peer(struct drbd_resource *resource,
						enum chg_state_flags flags)
{
	struct change_context context = {
		.resource = resource,
		.vnr = -1,
		.mask = { },
		.val = { },
		.target_node_id = -1,
		.flags = flags | CS_LOST_PEER |
			(resource->res_opts.quorum != QOU_OFF ? CS_FORCE_RECALC : 0),
		.change_local_state_last = false,
	};

	/* The other nodes get the request for an empty state change. I.e. they
	   will agree to this change request. At commit time we know where to
	   go from the D_CONSISTENT, since we got the primary mask. */
	return change_cluster_wide_state(do_twopc_after_lost_peer, &context, "lost-peer");
}

void drbd_empty_twopc_work_fn(struct work_struct *work)
{
	struct drbd_resource *resource = container_of(work, struct drbd_resource, empty_twopc);

	twopc_after_lost_peer(resource, CS_VERBOSE);

	clear_bit(TRY_BECOME_UP_TO_DATE_PENDING, &resource->flags);
	wake_up_all(&resource->state_wait);

	kref_debug_put(&resource->kref_debug, 11);
	kref_put(&resource->kref, drbd_destroy_resource);
}

/* A resumed Primary drives an empty 2PC so that far-away members it cannot
 * reach directly outdate themselves (do_twopc_after_lost_peer at PH_COMMIT ->
 * far_away_change on those nodes) before we resume.
 */
static enum drbd_state_rv twopc_primary_resume(struct drbd_resource *resource,
					       enum chg_state_flags flags)
{
	struct change_context context = {
		.resource = resource,
		.vnr = -1,
		.mask = { },
		.val = { },
		.target_node_id = -1,
		.flags = flags | CS_FORCE_RECALC,
		.change_local_state_last = true,
	};

	return change_cluster_wide_state(do_twopc_after_lost_peer, &context, "primary-resume");
}

void drbd_resume_twopc_work_fn(struct work_struct *work)
{
	struct drbd_resource *resource = container_of(work, struct drbd_resource, resume_twopc);
	unsigned long irq_flags;

	/* First outdate the far-away member(s) behind this Primary. */
	twopc_primary_resume(resource, CS_VERBOSE);

	/* Then release the hold, which resumes the held I/O. */
	begin_state_change(resource, &irq_flags, CS_VERBOSE | CS_FORCE_RECALC);
	resource->resume_held_for_outdate[NEW] = false;
	end_state_change(resource, &irq_flags, "primary-resumed");

	kref_debug_put(&resource->kref_debug, 11);
	kref_put(&resource->kref, drbd_destroy_resource);
}

static bool do_change_disk_state(struct change_context *context, enum change_phase phase)
{
	struct drbd_device *device =
		container_of(context, struct change_disk_state_context, context)->device;
	bool cluster_wide_state_change = false;

	if (device->disk_state[NOW] == D_ATTACHING &&
	    context->val.disk == D_NEGOTIATING) {
		if (device_has_peer_devices_with_disk(device)) {
			cluster_wide_state_change =
				supports_two_phase_commit(device->resource);
		} else {
			/* very last part of attach */
			/* ldev_safe: D_ATTACHING->D_NEGOTIATING, state_rwlock held, ldev exists */
			context->val.disk = disk_state_from_md(device);
			restore_outdated_in_pdsk(device);
		}
	} else if (device->disk_state[NOW] != D_DETACHING &&
		   context->val.disk == D_DETACHING &&
		   device_has_connected_peer_devices(device)) {
		cluster_wide_state_change = true;
	}
	__change_disk_state(device, context->val.disk);
	return phase != PH_PREPARE || cluster_wide_state_change;
}

enum drbd_state_rv change_disk_state(struct drbd_device *device,
				     enum drbd_disk_state disk_state,
				     enum chg_state_flags flags,
				     const char *tag,
				     const char **err_str)
{
	struct change_disk_state_context disk_state_context = {
		.context = {
			.resource = device->resource,
			.vnr = device->vnr,
			.mask = { { .disk = disk_MASK } },
			.val = { { .disk = disk_state } },
			.target_node_id = -1,
			.flags = flags,
			.change_local_state_last = true,
			.err_str = err_str,
		},
		.device = device,
	};

	return change_cluster_wide_state(do_change_disk_state,
					 &disk_state_context.context, tag);
}

void __change_cstate(struct drbd_connection *connection, enum drbd_conn_state cstate)
{
	if (cstate == C_DISCONNECTING)
		set_bit(DISCONNECT_EXPECTED, &connection->flags);

	connection->cstate[NEW] = cstate;
	if (cstate < C_CONNECTED) {
		struct drbd_peer_device *peer_device;
		int vnr;

		rcu_read_lock();
		idr_for_each_entry(&connection->peer_devices, peer_device, vnr)
			__change_repl_state(peer_device, L_OFF);
		rcu_read_unlock();
	}
}


enum outdate_what { OUTDATE_NOTHING, OUTDATE_DISKS, OUTDATE_PEER_DISKS };

static enum outdate_what outdate_on_disconnect(struct drbd_connection *connection)
{
	struct drbd_resource *resource = connection->resource;

	if (connection->cstate[NOW] == C_CONNECTED &&
	    (connection->fencing_policy >= FP_RESOURCE ||
	     connection->resource->res_opts.quorum != QOU_OFF) &&
	    resource->role[NOW] != connection->peer_role[NOW]) {
		/* primary politely disconnects from secondary,
		 * tells peer to please outdate itself */
		if (resource->role[NOW] == R_PRIMARY)
			return OUTDATE_PEER_DISKS;

		/* secondary politely disconnect from primary,
		 * proposes to outdate itself. */
		if (connection->peer_role[NOW] == R_PRIMARY)
			return OUTDATE_DISKS;
	}
	return OUTDATE_NOTHING;
}

static void __change_cstate_and_outdate(struct drbd_connection *connection,
					enum drbd_conn_state cstate,
					enum outdate_what outdate_what)
{
	__change_cstate(connection, cstate);
	switch (outdate_what) {
	case OUTDATE_DISKS:
		__downgrade_disk_states(connection->resource, D_OUTDATED);
		break;
	case OUTDATE_PEER_DISKS:
		__downgrade_peer_disk_states(connection, D_OUTDATED);
		break;
	case OUTDATE_NOTHING:
		break;
	}
}

void apply_connect(struct drbd_connection *connection, bool commit)
{
	struct drbd_peer_device *peer_device;
	int vnr;

	if (!commit || connection->cstate[NEW] != C_CONNECTED)
		return;

	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		struct drbd_device *device = peer_device->device;
		union drbd_state s = peer_device->connect_state;

		if (s.disk != D_MASK)
			__change_disk_state(device, s.disk);
		if (device->disk_state[NOW] != D_NEGOTIATING)
			__change_repl_state(peer_device, s.conn);
		__change_peer_disk_state(peer_device, s.pdsk);
		__change_resync_susp_peer(peer_device, s.peer_isp);

		if (s.conn == L_OFF)
			__change_cstate(connection, C_DISCONNECTING);

		if (commit)
			clear_bit(DISCARD_MY_DATA, peer_device->flags);
	}
}

struct change_cstate_context {
	struct change_context context;
	struct drbd_connection *connection;
	enum outdate_what outdate_what;
};

static bool do_change_cstate(struct change_context *context, enum change_phase phase)
{
	struct change_cstate_context *cstate_context =
		container_of(context, struct change_cstate_context, context);
	struct drbd_connection *connection = cstate_context->connection;
	struct drbd_resource *resource = context->resource;
	struct twopc_reply *reply = &resource->twopc_reply;

	if (phase == PH_PREPARE) {
		cstate_context->outdate_what = OUTDATE_NOTHING;
		if (context->val.conn == C_DISCONNECTING && !(context->flags & CS_HARD)) {
			cstate_context->outdate_what =
				outdate_on_disconnect(connection);
			switch (cstate_context->outdate_what) {
			case OUTDATE_DISKS:
				context->mask.disk = disk_MASK;
				context->val.disk = D_OUTDATED;
				break;
			case OUTDATE_PEER_DISKS:
				context->mask.pdsk = pdsk_MASK;
				context->val.pdsk = D_OUTDATED;
				break;
			case OUTDATE_NOTHING:
				break;
			}
		}
	}
	if ((context->val.conn == C_CONNECTED && connection->cstate[NEW] == C_CONNECTING) ||
	    context->val.conn != C_CONNECTED)
		__change_cstate_and_outdate(connection,
					    context->val.conn,
					    cstate_context->outdate_what);

	if (context->val.conn == C_CONNECTED &&
	    connection->agreed_pro_version >= 117)
		apply_connect(connection, phase == PH_COMMIT);

	if (phase == PH_COMMIT) {
		u64 directly_reachable = directly_connected_nodes(resource, NEW) |
			NODE_MASK(resource->res_opts.node_id);

		if (reply->primary_nodes & ~directly_reachable)
			__outdate_myself(resource);
	}

	if (context->val.conn == C_CONNECTED && connection->peer_role[NOW] == R_UNKNOWN) {
		enum drbd_role target_role =
			(reply->primary_nodes & NODE_MASK(context->target_node_id)) ?
			R_PRIMARY : R_SECONDARY;

		__change_peer_role(connection, target_role);
	}

	return phase != PH_PREPARE ||
	       context->val.conn == C_CONNECTED ||
	       (context->val.conn == C_DISCONNECTING &&
		connection->cstate[NOW] == C_CONNECTED);
}

/**
 * change_cstate_tag()  -  change the connection state of a connection
 * @connection: DRBD connection.
 * @cstate: The connection state to change to.
 * @flags: State change flags.
 * @tag: State change tag to print in status messages.
 * @err_str: Pointer to save the error string to.
 *
 * When disconnecting from a peer, we may also need to outdate the local or
 * peer disks depending on the fencing policy.  This cannot easily be split
 * into two state changes.
 */
enum drbd_state_rv change_cstate_tag(struct drbd_connection *connection,
				    enum drbd_conn_state cstate,
				    enum chg_state_flags flags,
				    const char *tag,
				    const char **err_str)
{
	struct change_cstate_context cstate_context = {
		.context = {
			.resource = connection->resource,
			.vnr = -1,
			.mask = { { .conn = conn_MASK } },
			.val = { { .conn = cstate } },
			.target_node_id = connection->peer_node_id,
			.flags = flags,
			.change_local_state_last = true,
			.err_str = err_str,
		},
		.connection = connection,
	};

	if (cstate == C_CONNECTED) {
		cstate_context.context.mask.role = role_MASK;
		cstate_context.context.val.role = connection->resource->role[NOW];
	}

	/*
	 * Hard connection state changes like a protocol error or forced
	 * disconnect may occur while we are holding resource->state_sem.  In
	 * that case, omit CS_SERIALIZE so that we don't deadlock trying to
	 * grab that mutex again.
	 */
	if (!(flags & CS_HARD))
		cstate_context.context.flags |= CS_SERIALIZE;

	return change_cluster_wide_state(do_change_cstate, &cstate_context.context, tag);
}

void __change_peer_role(struct drbd_connection *connection, enum drbd_role peer_role)
{
	connection->peer_role[NEW] = peer_role;
}

void __change_repl_state(struct drbd_peer_device *peer_device, enum drbd_repl_state repl_state)
{
	peer_device->repl_state[NEW] = repl_state;
	if (repl_state > L_OFF)
		peer_device->connection->cstate[NEW] = C_CONNECTED;
}

struct change_repl_context {
	struct change_context context;
	struct drbd_peer_device *peer_device;
};

static bool do_change_repl_state(struct change_context *context, enum change_phase phase)
{
	struct change_repl_context *repl_context =
		container_of(context, struct change_repl_context, context);
	struct drbd_peer_device *peer_device = repl_context->peer_device;
	enum drbd_repl_state *repl_state = peer_device->repl_state;
	enum drbd_repl_state new_repl_state = context->val.conn;
	bool cluster_wide = context->flags & CS_CLUSTER_WIDE;

	__change_repl_state(peer_device, new_repl_state);

	return phase != PH_PREPARE ||
		((repl_state[NOW] >= L_ESTABLISHED &&
		  (new_repl_state == L_STARTING_SYNC_S || new_repl_state == L_STARTING_SYNC_T)) ||
		 (repl_state[NOW] == L_ESTABLISHED &&
		  (new_repl_state == L_VERIFY_S || new_repl_state == L_OFF)) ||
		 (repl_state[NOW] == L_ESTABLISHED && cluster_wide &&
		  (new_repl_state == L_WF_BITMAP_S || new_repl_state == L_WF_BITMAP_T)));
}

enum drbd_state_rv change_repl_state(struct drbd_peer_device *peer_device,
				     enum drbd_repl_state new_repl_state,
				     enum chg_state_flags flags,
				     const char *tag)
{
	struct change_repl_context repl_context = {
		.context = {
			.resource = peer_device->device->resource,
			.vnr = peer_device->device->vnr,
			.mask = { { .conn = conn_MASK } },
			.val = { { .conn = new_repl_state } },
			.target_node_id = peer_device->node_id,
			.flags = flags
		},
		.peer_device = peer_device
	};

	if (new_repl_state == L_WF_BITMAP_S || new_repl_state == L_VERIFY_S)
		repl_context.context.change_local_state_last = true;

	return change_cluster_wide_state(do_change_repl_state, &repl_context.context, tag);
}

enum drbd_state_rv stable_change_repl_state(struct drbd_peer_device *peer_device,
					    enum drbd_repl_state repl_state,
					    enum chg_state_flags flags,
					    const char *tag)
{
	return stable_state_change(peer_device->device->resource,
		change_repl_state(peer_device, repl_state, flags, tag));
}

void __change_peer_disk_state(struct drbd_peer_device *peer_device, enum drbd_disk_state disk_state)
{
	peer_device->disk_state[NEW] = disk_state;
}

void __downgrade_peer_disk_states(struct drbd_connection *connection, enum drbd_disk_state disk_state)
{
	struct drbd_peer_device *peer_device;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		if (peer_device->disk_state[NEW] > disk_state)
			__change_peer_disk_state(peer_device, disk_state);
	}
	rcu_read_unlock();
}

enum drbd_state_rv change_peer_disk_state(struct drbd_peer_device *peer_device,
					  enum drbd_disk_state disk_state,
					  enum chg_state_flags flags,
					  const char *tag)
{
	struct drbd_resource *resource = peer_device->device->resource;
	unsigned long irq_flags;

	begin_state_change(resource, &irq_flags, flags);
	__change_peer_disk_state(peer_device, disk_state);
	return end_state_change(resource, &irq_flags, tag);
}

void __change_resync_susp_user(struct drbd_peer_device *peer_device,
				       bool value)
{
	peer_device->resync_susp_user[NEW] = value;
}

enum drbd_state_rv change_resync_susp_user(struct drbd_peer_device *peer_device,
						   bool value,
						   enum chg_state_flags flags)
{
	struct drbd_resource *resource = peer_device->device->resource;
	unsigned long irq_flags;

	begin_state_change(resource, &irq_flags, flags);
	__change_resync_susp_user(peer_device, value);
	return end_state_change(resource, &irq_flags, value ? "pause-sync" : "resume-sync");
}

void __change_resync_susp_peer(struct drbd_peer_device *peer_device,
				       bool value)
{
	peer_device->resync_susp_peer[NEW] = value;
}

void __change_resync_susp_dependency(struct drbd_peer_device *peer_device,
					     bool value)
{
	peer_device->resync_susp_dependency[NEW] = value;
}

void __change_resync_susp_max_parallel(struct drbd_peer_device *peer_device,
				       bool value)
{
	peer_device->resync_susp_max_parallel[NEW] = value;
}

static void log_current_uuids(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	struct drbd_connection *connection;
	char msg[120];
	int ret, pos = 0;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (peer_device->disk_state[NOW] != D_UP_TO_DATE)
			continue;
		connection = peer_device->connection;
		ret = snprintf(msg + pos, 120 - pos, "%s: %016llX ",
			       rcu_dereference(connection->transport.net_conf)->name,
			       peer_device->current_uuid);
		if (ret > 0)
			pos += ret;
		if (pos >= 120)
			break;
	}
	rcu_read_unlock();
	drbd_warn(device, "%s", msg);
}

bool drbd_res_data_accessible(struct drbd_resource *resource)
{
	bool data_accessible = false;
	struct drbd_device *device;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		if (drbd_data_accessible(device, NOW)) {
			data_accessible = true;
			break;
		}
	}
	rcu_read_unlock();

	return data_accessible;
}

/**
 * calc_data_accessible() - returns if up-to-data data is reachable
 *
 * @state_change: where to get the state information from
 * @n_device:     index into the devices array
 * @which:        OLD or NEW
 *
 * calc_data_accessible() returns true if either the local disk is up-to-date
 * or of the peers. The related drbd_data_accessible() computes the same
 * result from different inputs.
 */
static bool calc_data_accessible(struct drbd_state_change *state_change, int n_device,
				 enum which_state which)
{
	struct drbd_device_state_change *device_state_change = &state_change->devices[n_device];
	enum drbd_disk_state *disk_state = device_state_change->disk_state;
	int n_connection;

	if (disk_state[which] == D_UP_TO_DATE)
		return true;

	for (n_connection = 0; n_connection < state_change->n_connections; n_connection++) {
		struct drbd_peer_device_state_change *peer_device_state_change =
			&state_change->peer_devices[
				n_device * state_change->n_connections + n_connection];
		struct drbd_peer_device *peer_device = peer_device_state_change->peer_device;
		enum drbd_disk_state *peer_disk_state = peer_device_state_change->disk_state;
		struct drbd_net_conf *nc;

		rcu_read_lock();
		nc = rcu_dereference(peer_device->connection->transport.net_conf);
		if (nc && !nc->allow_remote_read) {
			rcu_read_unlock();
			continue;
		}
		rcu_read_unlock();
		if (peer_disk_state[which] == D_UP_TO_DATE)
			return true;
	}

	return false;
}

/**
 * drbd_data_accessible() - returns if up-to-data data is reachable
 *
 * @device: the device, the question is about
 * @which:  OLD, NEW, or NOW (Only use OLD within a state change!)
 *
 * drbd_data_accessible() returns true if either the local disk is up-to-date
 * or of the peers. The related calc_data_accessible() computes the same
 * result from different inputs.
 */
bool drbd_data_accessible(struct drbd_device *device, enum which_state which)
{
	struct drbd_peer_device *peer_device;
	bool data_accessible = false;

	if (device->disk_state[which] == D_UP_TO_DATE)
		return true;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		struct drbd_net_conf *nc;

		nc = rcu_dereference(peer_device->connection->transport.net_conf);
		if (nc && !nc->allow_remote_read)
			continue;
		if (peer_device->disk_state[which] == D_UP_TO_DATE) {
			data_accessible = true;
			break;
		}
	}
	rcu_read_unlock();

	return data_accessible;
}
/* drbd_data_accessible() and exposable_data_uuid() have the same structure. By intention. */
static u64 exposable_data_uuid(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	u64 uuid = 0;

	if (get_ldev_if_state(device, D_UP_TO_DATE)) {
		uuid = device->ldev->md.current_uuid;
		put_ldev(device);
		return uuid;
	}

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		struct drbd_net_conf *nc;

		nc = rcu_dereference(peer_device->connection->transport.net_conf);
		if (nc && !nc->allow_remote_read)
			continue;
		if (peer_device->disk_state[NOW] == D_UP_TO_DATE &&
		    (uuid & ~UUID_PRIMARY) != (peer_device->current_uuid & ~UUID_PRIMARY)) {
			if (!uuid) {
				uuid = peer_device->current_uuid;
				continue;
			}
			drbd_err(device, "Multiple UpToDate peers have different current UUIDs\n");
			log_current_uuids(device);
		}
	}
	rcu_read_unlock();

	return uuid;
}

static void ensure_exposed_data_uuid(struct drbd_device *device)
{
	u64 uuid = exposable_data_uuid(device);

	if (uuid)
		drbd_uuid_set_exposed(device, uuid, true);

}

/* Between 9.1.7 and 9.1.12 drbd was setting MDF_NODE_EXISTS for all peers.
 * With that the flag got useless. It is a meta-data flag that persists.
 * Clear it for all not configured nodes if we find it in every peer slot.
 */
static void check_wrongly_set_mdf_exists(struct drbd_device *device)
{
	struct drbd_resource *resource = device->resource;
	const int my_node_id = resource->res_opts.node_id;
	bool wrong = true;
	int node_id;

	if (!get_ldev(device))
		return;

	rcu_read_lock();

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_device *peer_device = peer_device_by_node_id(device, node_id);
		struct drbd_peer_md *peer_md = &device->ldev->md.peers[node_id];

		if (!test_bit(__MDF_NODE_EXISTS, &peer_md->flags) &&
		    !peer_device && node_id != my_node_id) {
			wrong = false;
			break;
		}
	}

	if (wrong) {
		for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
			struct drbd_peer_device *peer_device = peer_device_by_node_id(device, node_id);
			struct drbd_peer_md *peer_md = &device->ldev->md.peers[node_id];

			if (!peer_device)
				clear_bit(__MDF_NODE_EXISTS, &peer_md->flags);
		}
		if (!test_bit(WRONG_MDF_EXISTS, &resource->flags)) {
			set_bit(WRONG_MDF_EXISTS, &resource->flags);
			drbd_warn(resource, "Clearing excess MDF_NODE_EXISTS flags\n");
		}
	}
	rcu_read_unlock();
	put_ldev(device);
}
