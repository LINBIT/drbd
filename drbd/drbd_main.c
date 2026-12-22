// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 1999-2008, Philipp Reisner <philipp.reisner@linbit.com>.
 * Copyright (C) 2002-2008, Lars Ellenberg <lars.ellenberg@linbit.com>.
 * Copyright (C) 2001-2008, LINBIT Information Technologies GmbH.
 * Copyright (C) 2008, LINBIT HA-Solutions GmbH.
 */

#define pr_fmt(fmt)	KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/jiffies.h>
#include <linux/drbd.h>
#include <asm/types.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <linux/ctype.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/proc_fs.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/memcontrol.h> /* needed on kernels <4.3 */
#include <linux/mm_inline.h>
#include <linux/slab.h>
#include <linux/notifier.h>
#include <linux/workqueue.h>
#include <linux/kthread.h>
#include <linux/vmalloc.h>
#include <linux/dynamic_debug.h>
#include <linux/libnvdimm.h>
#include <linux/string.h>
#include <linux/swab.h>
#include <linux/overflow.h>
#include <linux/inetdevice.h>
#include <linux/topology.h>

#include <uapi/linux/drbd_genl.h>
#include <linux/drbd_limits.h>
#include "drbd_int.h"
#include "drbd_protocol.h"
#include "drbd_req.h"
#include "drbd_vli.h"
#include "drbd_debugfs.h"
#include "drbd_meta_data.h"
#include "drbd_legacy_84.h"
#include "drbd_dax_pmem.h"

static int drbd_open(struct gendisk *gd, blk_mode_t mode);
static void drbd_release(struct gendisk *gd);
static void md_sync_timer_fn(struct timer_list *t);
static int w_bitmap_io(struct drbd_work *w, int unused);
static int flush_send_buffer(struct drbd_connection *connection, enum drbd_stream drbd_stream);
static u64 __set_bitmap_slots(struct drbd_device *device, u64 bitmap_uuid, u64 do_nodes);
static u64 __test_bitmap_slots(struct drbd_device *device);
static void drbd_send_ping_ack_wf(struct work_struct *ws);
static void __net_exit __drbd_net_exit(struct net *net);

MODULE_AUTHOR("Philipp Reisner <phil@linbit.com>, "
	      "Lars Ellenberg <lars@linbit.com>");
MODULE_DESCRIPTION("drbd - Distributed Replicated Block Device v" REL_VERSION);
MODULE_VERSION(DRBD_PROC_VERSION);
MODULE_LICENSE("GPL");
MODULE_PARM_DESC(minor_count, "Approximate number of drbd devices ("
		 __stringify(DRBD_MINOR_COUNT_MIN) "-" __stringify(DRBD_MINOR_COUNT_MAX) ")");
MODULE_ALIAS_BLOCKDEV_MAJOR(DRBD_MAJOR);
MODULE_SOFTDEP("post: handshake");

#include <linux/moduleparam.h>

#ifdef CONFIG_DRBD_FAULT_INJECTION
int drbd_enable_faults;
int drbd_fault_rate;
static int drbd_fault_count;
static int drbd_fault_devs;

/* bitmap of enabled faults */
module_param_named(enable_faults, drbd_enable_faults, int, 0664);
/* fault rate % value - applies to all enabled faults */
module_param_named(fault_rate, drbd_fault_rate, int, 0664);
/* count of faults inserted */
module_param_named(fault_count, drbd_fault_count, int, 0664);
/* bitmap of devices to insert faults on */
module_param_named(fault_devs, drbd_fault_devs, int, 0644);
#endif

/* module parameters we can keep static */
static bool drbd_disable_sendpage;
static bool drbd_allow_oos; /* allow_open_on_secondary */
MODULE_PARM_DESC(allow_oos, "DONT USE!");
module_param_named(disable_sendpage, drbd_disable_sendpage, bool, 0644);
module_param_named(allow_oos, drbd_allow_oos, bool, 0);

/* module parameters shared with defaults */
unsigned int drbd_minor_count = DRBD_MINOR_COUNT_DEF;
/* Module parameter for setting the user mode helper program
 * to run. Default is /sbin/drbdadm */
char drbd_usermode_helper[80] = "/sbin/drbdadm";
module_param_named(minor_count, drbd_minor_count, uint, 0444);
module_param_string(usermode_helper, drbd_usermode_helper, sizeof(drbd_usermode_helper), 0644);

static int param_set_drbd_protocol_version(const char *s, const struct kernel_param *kp)
{
	unsigned long long tmp;
	unsigned int *res = kp->arg;
	int rv;

	rv = kstrtoull(s, 0, &tmp);
	if (rv < 0)
		return rv;
	if (!drbd_protocol_version_acceptable(tmp))
		return -ERANGE;
	*res = tmp;
	return 0;
}

#define param_check_drbd_protocol_version	param_check_uint
#define param_get_drbd_protocol_version		param_get_uint

static const struct kernel_param_ops param_ops_drbd_protocol_version = {
	.set = param_set_drbd_protocol_version,
	.get = param_get_drbd_protocol_version,
};

unsigned int drbd_protocol_version_min = PRO_VERSION_8_MIN;
module_param_named(protocol_version_min, drbd_protocol_version_min, drbd_protocol_version, 0644);

static int param_set_max_parallel_resyncs(const char *s, const struct kernel_param *kp)
{
	int rv = param_set_uint(s, kp);

	if (rv == 0)
		drbd_apply_resync_max_parallel();
	return rv;
}

static const struct kernel_param_ops param_ops_max_parallel_resyncs = {
	.set = param_set_max_parallel_resyncs,
	.get = param_get_uint,
};

unsigned int drbd_max_parallel_resyncs;	/* 0 = unlimited */
module_param_cb(max_parallel_resyncs, &param_ops_max_parallel_resyncs,
		&drbd_max_parallel_resyncs, 0644);
MODULE_PARM_DESC(max_parallel_resyncs,
	"Cap on volumes resyncing in parallel (0 = unlimited)");
#define protocol_version_min_desc								\
	"\n\t\tReject DRBD dialects older than this.\n\t\t"					\
	"Supported: "										\
	"DRBD 8 [" __stringify(PRO_VERSION_8_MIN) "-" __stringify(PRO_VERSION_8_MAX) "]; "	\
	"DRBD 9 [" __stringify(PRO_VERSION_MIN) "-" __stringify(PRO_VERSION_MAX) "].\n\t\t"	\
	"Default: " __stringify(PRO_VERSION_8_MIN)
MODULE_PARM_DESC(protocol_version_min, protocol_version_min_desc);

#define param_check_drbd_strict_names		param_check_bool
#define param_get_drbd_strict_names		param_get_bool
static const struct kernel_param_ops param_ops_drbd_strict_names = {
	.set = param_set_drbd_strict_names,
	.get = param_get_drbd_strict_names,
};
bool drbd_strict_names = true;
MODULE_PARM_DESC(strict_names, "restrict resource and connection names to ascii alnum and a subset of punct");
module_param_named(strict_names, drbd_strict_names, drbd_strict_names, 0644);

/* in 2.6.x, our device mapping and config info contains our virtual gendisks
 * as member "struct gendisk *vdisk;"
 */
struct idr drbd_devices;
LIST_HEAD(drbd_resources);
static DEFINE_SPINLOCK(drbd_devices_lock);
DEFINE_MUTEX(resources_mutex);

struct workqueue_struct *ping_ack_sender;
struct kmem_cache *drbd_request_cache;
struct kmem_cache *drbd_ee_cache;	/* peer requests */
struct kmem_cache *drbd_al_ext_cache;	/* activity log extents */
mempool_t drbd_request_mempool;
mempool_t drbd_ee_mempool;
mempool_t drbd_md_io_page_pool;
mempool_t drbd_buffer_page_pool;
struct bio_set drbd_md_io_bio_set;
struct bio_set drbd_io_bio_set;
struct bio_set drbd_peer_bio_set;

static const struct block_device_operations drbd_ops = {
	.owner		= THIS_MODULE,
	.submit_bio	= drbd_submit_bio,
	.open		= drbd_open,
	.release	= drbd_release,
};

static struct pernet_operations drbd_pernet_ops = {
	.exit = __drbd_net_exit,
};

struct drbd_connection *__drbd_next_connection_ref(u64 *visited,
						   struct drbd_connection *connection,
						   struct drbd_resource *resource)
{
	int node_id;

	rcu_read_lock();
	if (!connection) {
		connection = list_first_or_null_rcu(&resource->connections,
						    struct drbd_connection,
						    connections);
		*visited = 0;
	} else {
		struct list_head *pos;
		bool previous_visible; /* on the resources connections list */

		pos = rcu_dereference(list_next_rcu(&connection->connections));
		/* follow the pointer first, then check if the previous element was
		   still an element on the list of visible connections. */
		smp_rmb();
		previous_visible = !test_bit(C_UNREGISTERED, &connection->flags);

		kref_debug_put(&connection->kref_debug, 13);
		kref_put(&connection->kref, drbd_destroy_connection);

		if (pos == &resource->connections) {
			connection = NULL;
		} else if (previous_visible) {	/* visible -> we are now on a vital element */
			connection = list_entry_rcu(pos, struct drbd_connection, connections);
		} else { /* not visible -> pos might point to a dead element now */
			for_each_connection_rcu(connection, resource) {
				node_id = connection->peer_node_id;
				if (!(*visited & NODE_MASK(node_id)))
					goto found;
			}
			connection = NULL;
		}
	}

	if (connection) {
found:
		node_id = connection->peer_node_id;
		*visited |= NODE_MASK(node_id);

		kref_get(&connection->kref);
		kref_debug_get(&connection->kref_debug, 13);
	}

	rcu_read_unlock();
	return connection;
}


struct drbd_peer_device *__drbd_next_peer_device_ref(u64 *visited,
						     struct drbd_peer_device *peer_device,
						     struct drbd_device *device)
{
	rcu_read_lock();
	if (!peer_device) {
		peer_device = list_first_or_null_rcu(&device->peer_devices,
						    struct drbd_peer_device,
						    peer_devices);
		*visited = 0;
	} else {
		struct list_head *pos;
		bool previous_visible;

		pos = rcu_dereference(list_next_rcu(&peer_device->peer_devices));
		smp_rmb();
		previous_visible = !test_bit(C_UNREGISTERED, &peer_device->connection->flags);

		kref_debug_put(&peer_device->connection->kref_debug, 15);
		kref_put(&peer_device->connection->kref, drbd_destroy_connection);

		if (pos == &device->peer_devices) {
			peer_device = NULL;
		} else if (previous_visible) {
			peer_device = list_entry_rcu(pos, struct drbd_peer_device, peer_devices);
		} else {
			for_each_peer_device_rcu(peer_device, device) {
				if (!(*visited & NODE_MASK(peer_device->node_id)))
					goto found;
			}
			peer_device = NULL;
		}
	}

	if (peer_device) {
found:
		*visited |= NODE_MASK(peer_device->node_id);

		kref_get(&peer_device->connection->kref);
		kref_debug_get(&peer_device->connection->kref_debug, 15);
	}

	rcu_read_unlock();
	return peer_device;
}

static void dump_epoch(struct drbd_resource *resource, int node_id, int epoch)
{
	struct drbd_request *req;
	bool found_epoch = false;

	list_for_each_entry_rcu(req, &resource->transfer_log, tl_requests) {
		if (!found_epoch && req->epoch == epoch)
			found_epoch = true;

		if (found_epoch) {
			if (req->epoch != epoch)
				break;
			drbd_info(req->device, "XXX %u %llu+%u 0x%x 0x%x\n",
					req->epoch,
					(unsigned long long)req->i.sector, req->i.size >> 9,
					req->local_rq_state, req->net_rq_state[node_id]
				 );
		}
	}
}

/**
 * tl_release() - mark as BARRIER_ACKED all requests in the corresponding transfer log epoch
 * @connection:	DRBD connection.
 * @o_block_id: "block id" aka expected pointer address of the oldest request
 * @y_block_id: "block id" aka expected pointer address of the youngest request
 *		confirmed to be on stable storage.
 * @barrier_nr:	Expected identifier of the DRBD write barrier packet.
 * @set_size:	Expected number of requests before that barrier, respectively
 *		number of requests in the interval [o_block_id;y_block_id]
 *
 * Called for both P_BARRIER_ACK and P_CONFIRM_STABLE,
 * which is similar to an unsolicited partial barrier ack.
 *
 * Either barrier_nr (for barrier acks) or both o_block_id and y_blockid (for
 * confirm stable) are given.  For barrier acks, all requests in the epoch
 * designated by "barrier_nr" are confirmed to be on stable storage.
 *
 * For confirm stable, both o_block_id and y_block_id are given, barrier_nr is
 * ignored, and all requests from "o_block_id" up to and including y_block_id
 * are confirmed to be on stable storage on the reporting peer.
 *
 * In case the passed barrier_nr or set_size does not match the oldest
 * epoch of not yet barrier-acked requests, this function will cause a
 * termination of the connection.
 */
int tl_release(struct drbd_connection *connection,
		uint64_t o_block_id,
		uint64_t y_block_id,
		unsigned int barrier_nr,
		unsigned int set_size)
{
	struct drbd_resource *resource = connection->resource;
	const int idx = connection->peer_node_id;
	struct drbd_request *r;
	struct drbd_request *req = NULL;
	struct drbd_request *req_y = NULL;
	int expect_epoch = 0;
	int expect_size = 0;

	rcu_read_lock();
	/* find oldest not yet barrier-acked write request,
	 * count writes in its epoch. */
	r = READ_ONCE(connection->req_not_net_done);
	if (r == NULL) {
		drbd_err(connection, "BarrierAck #%u received, but req_not_net_done = NULL\n",
			 barrier_nr);
		goto bail;
	}
	smp_rmb(); /* paired with smp_wmb() in set_cache_ptr_if_null() */
	list_for_each_entry_from_rcu(r, &resource->transfer_log, tl_requests) {
		unsigned int local_rq_state, net_rq_state;

		spin_lock_irq(&r->rq_lock);
		local_rq_state = r->local_rq_state;
		net_rq_state = r->net_rq_state[idx];
		spin_unlock_irq(&r->rq_lock);

		if (!req) {
			if (!(local_rq_state & RQ_WRITE))
				continue;
			if (!(net_rq_state & RQ_NET_MASK))
				continue;
			if (net_rq_state & RQ_NET_DONE)
				continue;
			req = r;
			expect_epoch = req->epoch;
			expect_size++;
		} else {
			const u16 s = r->net_rq_state[idx];

			if (r->epoch != expect_epoch)
				break;
			if (!(local_rq_state & RQ_WRITE))
				continue;
			/* probably a "send_out_of_sync", during Ahead/Behind mode,
			 * while at least one volume already started to resync again.
			 * Or a write that was not replicated during a resync, and
			 * replication has been enabled since it was submitted.
			 */
			if ((s & RQ_NET_MASK) && !(s & RQ_EXP_BARR_ACK))
				continue;
			/* Count only what the peer counts: writes still outstanding
			 * towards it, not one already done or never sent to it.
			 */
			if (s & RQ_NET_DONE || (s & RQ_NET_MASK) == 0)
				dynamic_drbd_dbg(connection,
					"not counting state flags: 0x%x during BarrierAck #%u\n",
					s, barrier_nr);
			else
				expect_size++;
		}
		if (y_block_id && (struct drbd_request *)(unsigned long)y_block_id == r) {
			req_y = r;
			break;
		}
	}

	/* first some paranoia code */
	if (o_block_id) {
		if ((struct drbd_request *)(unsigned long)o_block_id != req) {
			drbd_err(connection, "BAD! ConfirmedStable: expected %p, found %p\n",
				(struct drbd_request *)(unsigned long)o_block_id, req);
			goto bail;
		}
		if (!req_y) {
			drbd_err(connection, "BAD! ConfirmedStable: expected youngest request %p NOT found\n",
				(struct drbd_req *)(unsigned long)y_block_id);
			goto bail;
		}
		/* A P_CONFIRM_STABLE cannot tell me the to-be-expected barrier nr,
		 * it does not know it yet. But we just confirmed it knew the
		 * expected request, so just use that one. */
		barrier_nr = expect_epoch;
		/* Both requests referenced must be in the same epoch. */
		if (req_y->epoch != expect_epoch) {
			drbd_err(connection, "BAD! ConfirmedStable: reported requests not in the same epoch (%u != %u)\n",
				req->epoch, req_y->epoch);
			goto bail;
		}
	}
	if (req == NULL) {
		drbd_err(connection, "BAD! BarrierAck #%u received, but no epoch in tl!?\n",
			 barrier_nr);
		goto bail;
	}
	if (expect_epoch != barrier_nr) {
		drbd_err(connection, "BAD! BarrierAck #%u received, expected #%u!\n",
			 barrier_nr, expect_epoch);
		goto bail;
	}

	if (expect_size != set_size) {
		if (!o_block_id) {
			DEFINE_DYNAMIC_DEBUG_METADATA(ddm, "Bad barrier ack dump");

			drbd_err(connection, "BAD! BarrierAck #%u received with n_writes=%u, expected n_writes=%u!\n",
				 barrier_nr, set_size, expect_size);

			if (DYNAMIC_DEBUG_BRANCH(ddm))
				dump_epoch(resource, connection->peer_node_id, expect_epoch);
		} else
			drbd_err(connection, "BAD! ConfirmedStable [%p,%p] received with n_writes=%u, expected n_writes=%u!\n",
				 req, req_y, set_size, expect_size);
		goto bail;
	}

	/* Clean up list of requests processed during current epoch. */
	list_for_each_entry_from_rcu(req, &resource->transfer_log, tl_requests) {
		struct drbd_peer_device *peer_device;

		if (req->epoch != expect_epoch)
			break;
		peer_device = conn_peer_device(connection, req->device->vnr);
		req_mod(req, BARRIER_ACKED, peer_device);
		if (req == req_y)
			break;
	}
	rcu_read_unlock();

	/* urgently flush out peer acks for P_CONFIRM_STABLE */
	if (req_y) {
		drbd_flush_peer_acks(resource);
	} else {
		WRITE_ONCE(connection->last_acked_epoch_nr, barrier_nr);
		wake_up(&resource->barrier_wait);
	}

	return 0;

bail:
	rcu_read_unlock();
	return -EPROTO;
}


/**
 * __tl_walk() - Walks the transfer log, and applies an action to all requests
 * @resource:	DRBD resource to opterate on
 * @connection: DRBD connection to operate on
 * @from_req:    If set, the walk starts from the request that this points to
 * @what:       The action/event to perform with all request objects
 *
 * @what might be one of CONNECTION_LOST, CONNECTION_LOST_WHILE_SUSPENDED,
 * RESEND, CANCEL_SUSPENDED_IO, COMPLETION_RESUMED.
 */
void __tl_walk(struct drbd_resource *const resource,
		struct drbd_connection *const connection,
		struct drbd_request **from_req,
		const enum drbd_req_event what)
{
	struct drbd_peer_device *peer_device;
	struct drbd_request *req = NULL;

	rcu_read_lock();
	if (from_req)
		req = READ_ONCE(*from_req);
	if (!req)
		req = list_entry_rcu(resource->transfer_log.next, struct drbd_request, tl_requests);
	smp_rmb(); /* paired with smp_wmb() in set_cache_ptr_if_null() */
	list_for_each_entry_from_rcu(req, &resource->transfer_log, tl_requests) {
		/* Skip if the request has already been destroyed. */
		if (!kref_get_unless_zero(&req->kref))
			continue;

		peer_device = connection == NULL ? NULL :
			conn_peer_device(connection, req->device->vnr);
		_req_mod(req, what, peer_device);
		kref_put(&req->kref, drbd_req_destroy);
	}
	rcu_read_unlock();
}

void tl_walk(struct drbd_connection *connection, struct drbd_request **from_req, enum drbd_req_event what)
{
	struct drbd_resource *resource = connection->resource;

	read_lock_irq(&resource->state_rwlock);
	__tl_walk(connection->resource, connection, from_req, what);
	read_unlock_irq(&resource->state_rwlock);
}

/**
 * tl_abort_disk_io() - Abort disk I/O for all requests for a certain device in the TL
 * @device:     DRBD device.
 */
void tl_abort_disk_io(struct drbd_device *device)
{
	struct drbd_resource *resource = device->resource;
	struct drbd_request *req;

	rcu_read_lock();
	list_for_each_entry_rcu(req, &resource->transfer_log, tl_requests) {
		if (!(READ_ONCE(req->local_rq_state) & RQ_LOCAL_PENDING))
			continue;
		if (req->device != device)
			continue;
		/* Skip if the request has already been destroyed. */
		if (!kref_get_unless_zero(&req->kref))
			continue;

		req_mod(req, ABORT_DISK_IO, NULL);
		kref_put(&req->kref, drbd_req_destroy);
	}
	rcu_read_unlock();
}

static int drbd_thread_setup(void *arg)
{
	struct drbd_thread *thi = (struct drbd_thread *) arg;
	struct drbd_resource *resource = thi->resource;
	struct drbd_connection *connection = thi->connection;
	unsigned long flags;
	int retval;

	allow_kernel_signal(DRBD_SIGKILL);
	allow_kernel_signal(SIGXCPU);

	if (connection)
		kref_get(&connection->kref);
	else
		kref_get(&resource->kref);
restart:
	retval = thi->function(thi);

	spin_lock_irqsave(&thi->t_lock, flags);

	/* if the receiver has been "EXITING", the last thing it did
	 * was set the conn state to "StandAlone",
	 * if now a re-connect request comes in, conn state goes C_UNCONNECTED,
	 * and receiver thread will be "started".
	 * drbd_thread_start needs to set "RESTARTING" in that case.
	 * t_state check and assignment needs to be within the same spinlock,
	 * so either thread_start sees EXITING, and can remap to RESTARTING,
	 * or thread_start see NONE, and can proceed as normal.
	 */

	if (thi->t_state == RESTARTING) {
		if (connection)
			drbd_info(connection, "Restarting %s thread\n", thi->name);
		else
			drbd_info(resource, "Restarting %s thread\n", thi->name);
		thi->t_state = RUNNING;
		spin_unlock_irqrestore(&thi->t_lock, flags);
		flush_signals(current); /* likely it got a signal to look at t_state... */
		goto restart;
	}

	thi->task = NULL;
	thi->t_state = NONE;
	smp_mb();

	if (connection)
		drbd_info(connection, "Terminating %s thread\n", thi->name);
	else
		drbd_info(resource, "Terminating %s thread\n", thi->name);

	complete(&thi->stop);
	spin_unlock_irqrestore(&thi->t_lock, flags);

	if (connection)
		kref_put(&connection->kref, drbd_destroy_connection);
	else
		kref_put(&resource->kref, drbd_destroy_resource);

	return retval;
}

static void drbd_thread_init(struct drbd_resource *resource, struct drbd_thread *thi,
			     int (*func) (struct drbd_thread *), const char *name)
{
	spin_lock_init(&thi->t_lock);
	thi->task    = NULL;
	thi->t_state = NONE;
	thi->function = func;
	thi->resource = resource;
	thi->connection = NULL;
	thi->name = name;
}

int drbd_thread_start(struct drbd_thread *thi)
{
	struct drbd_resource *resource = thi->resource;
	struct drbd_connection *connection = thi->connection;
	struct task_struct *nt;
	unsigned long flags;

	/* is used from state engine doing drbd_thread_stop_nowait,
	 * while holding the req lock irqsave */
	spin_lock_irqsave(&thi->t_lock, flags);

	switch (thi->t_state) {
	case NONE:
		if (connection)
			drbd_info(connection, "Starting %s thread (peer-node-id %d)\n",
				 thi->name, connection->peer_node_id);
		else
			drbd_info(resource, "Starting %s thread (node-id %d)\n",
				 thi->name, resource->res_opts.node_id);

		init_completion(&thi->stop);
		D_ASSERT(resource, thi->task == NULL);
		thi->reset_cpu_mask = 1;
		thi->t_state = RUNNING;
		spin_unlock_irqrestore(&thi->t_lock, flags);
		flush_signals(current); /* otherw. may get -ERESTARTNOINTR */

		nt = kthread_create(drbd_thread_setup, (void *) thi,
				    "drbd_%c_%s", thi->name[0], resource->name);

		if (IS_ERR(nt)) {
			if (connection)
				drbd_err(connection, "Couldn't start thread: %ld\n", PTR_ERR(nt));
			else
				drbd_err(resource, "Couldn't start thread: %ld\n", PTR_ERR(nt));

			spin_lock_irqsave(&thi->t_lock, flags);
			thi->t_state = NONE;
			spin_unlock_irqrestore(&thi->t_lock, flags);

			return false;
		}
		spin_lock_irqsave(&thi->t_lock, flags);
		thi->task = nt;
		thi->t_state = RUNNING;
		spin_unlock_irqrestore(&thi->t_lock, flags);
		wake_up_process(nt);
		break;
	case EXITING:
		thi->t_state = RESTARTING;
		if (connection)
			drbd_info(connection, "Restarting %s thread\n", thi->name);
		else
			drbd_info(resource, "Restarting %s thread\n", thi->name);
		fallthrough;
	case RUNNING:
	case RESTARTING:
	default:
		spin_unlock_irqrestore(&thi->t_lock, flags);
		break;
	}

	return true;
}


/* Like the restart path of drbd_thread_setup(), for a thread restarting in place. */
void drbd_thread_consume_restart(struct drbd_thread *thi)
{
	unsigned long flags;
	bool restarted = false;

	spin_lock_irqsave(&thi->t_lock, flags);
	if (thi->t_state == RESTARTING) {
		thi->t_state = RUNNING;
		restarted = true;
	}
	spin_unlock_irqrestore(&thi->t_lock, flags);

	if (restarted)
		flush_signals(current);
}

void _drbd_thread_stop(struct drbd_thread *thi, int restart, int wait)
{
	unsigned long flags;

	enum drbd_thread_state ns = restart ? RESTARTING : EXITING;

	/* may be called from state engine, holding the req lock irqsave */
	spin_lock_irqsave(&thi->t_lock, flags);

	if (thi->t_state == NONE) {
		spin_unlock_irqrestore(&thi->t_lock, flags);
		if (restart)
			drbd_thread_start(thi);
		return;
	}

	if (thi->t_state == EXITING && ns == RESTARTING) {
		/* Do not abort a stop request, otherwise a waiter might never wake up */
		spin_unlock_irqrestore(&thi->t_lock, flags);
		return;
	}

	if (thi->t_state != ns) {
		if (thi->task == NULL) {
			spin_unlock_irqrestore(&thi->t_lock, flags);
			return;
		}

		thi->t_state = ns;
		smp_mb();
		init_completion(&thi->stop);
		if (thi->task != current)
			send_sig(DRBD_SIGKILL, thi->task, 1);
	}
	spin_unlock_irqrestore(&thi->t_lock, flags);

	if (wait)
		wait_for_completion(&thi->stop);
}

#ifdef CONFIG_SMP
/*
 * drbd_calc_cpu_mask() - Generate CPU masks, spread over all CPUs
 * @cpu_mask:	result
 * @node:	NUMA node to choose the CPU from, or NUMA_NO_NODE for any
 * @avoid_cpu:	do not choose a CPU on the core of this CPU if possible, or -1
 *
 * Forces all threads of a resource onto the same CPU. This is beneficial for
 * DRBD's performance. May be overwritten by user's configuration.
 */
static void drbd_calc_cpu_mask(cpumask_var_t *cpu_mask, int node, int avoid_cpu)
{
	unsigned int *resources_per_cpu, min_index = ~0;

	resources_per_cpu = kcalloc(nr_cpu_ids, sizeof(*resources_per_cpu), GFP_KERNEL);
	if (resources_per_cpu) {
		struct drbd_resource *resource;
		unsigned int cpu, min = ~0;

		rcu_read_lock();
		for_each_resource_rcu(resource, &drbd_resources) {
			for_each_cpu(cpu, resource->cpu_mask)
				resources_per_cpu[cpu]++;
		}
		rcu_read_unlock();
retry:
		for_each_online_cpu(cpu) {
			if (node != NUMA_NO_NODE && cpu_to_node(cpu) != node)
				continue;
			if (avoid_cpu >= 0 &&
			    cpumask_test_cpu(cpu, topology_sibling_cpumask(avoid_cpu)))
				continue;
			if (resources_per_cpu[cpu] < min) {
				min = resources_per_cpu[cpu];
				min_index = cpu;
			}
		}
		if (min_index == ~0 && avoid_cpu >= 0) {
			avoid_cpu = -1;
			goto retry;
		}
		kfree(resources_per_cpu);
	}
	if (min_index == ~0) {
		cpumask_setall(*cpu_mask);
		return;
	}
	cpumask_set_cpu(min_index, *cpu_mask);
}

/* The NUMA node of the network device that has the local address of the path */
static int drbd_path_numa_node(struct drbd_path *path)
{
	struct net_device *dev;
	int node = NUMA_NO_NODE;

	/* Only IPv4 so far; an IPv6 lookup would make drbd depend on ipv6.ko */
	if (path->my_addr.ss_family != AF_INET)
		return NUMA_NO_NODE;

	rcu_read_lock();
	dev = __ip_dev_find(path->net,
			    ((struct sockaddr_in *)&path->my_addr)->sin_addr.s_addr, false);
	if (dev && dev->dev.parent)
		node = dev_to_node(dev->dev.parent);
	rcu_read_unlock();

	return node;
}

/* Does one of the established paths of the resource use a device on that node? */
static bool drbd_resource_has_path_on_node(struct drbd_resource *resource, int node)
{
	struct drbd_connection *connection;
	struct drbd_path *path;
	bool rv = false;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		list_for_each_entry_rcu(path, &connection->transport.paths, list) {
			if (!test_bit(TR_ESTABLISHED, &path->flags))
				continue;
			if (drbd_path_numa_node(path) == node) {
				rv = true;
				goto out;
			}
		}
	}
out:
	rcu_read_unlock();
	return rv;
}

/**
 * drbd_connection_established_set_cpu() - place the threads relative to the NIC
 * @connection:	connection that just got established, or whose net_irq_cpu changed
 *
 * The CPU for the threads of a resource gets chosen when the resource is
 * created. Only once a path is established it is known which network device
 * carries the replication traffic, and only once data arrives it is known on
 * which CPU the transport processes its completions.
 *
 * If the user did not configure a cpu-mask, move all threads of the resource
 * to a CPU on the NUMA node of that network device, that is not on the core
 * which processes the completions. A CPU on another node stays if one of the
 * other established paths of the resource uses a device on that node.
 */
void drbd_connection_established_set_cpu(struct drbd_connection *connection)
{
	struct drbd_resource *resource = connection->resource;
	int irq_cpu = READ_ONCE(connection->net_irq_cpu);
	struct drbd_connection *c;
	cpumask_var_t new_cpu_mask;
	int node = NUMA_NO_NODE;
	struct drbd_path *path;
	bool on_irq_core;
	unsigned int cur;

	if (irq_cpu >= 0 && cpu_online(irq_cpu)) {
		node = cpu_to_node(irq_cpu);
	} else {
		irq_cpu = -1;
		rcu_read_lock();
		list_for_each_entry_rcu(path, &connection->transport.paths, list) {
			if (!test_bit(TR_ESTABLISHED, &path->flags))
				continue;
			node = drbd_path_numa_node(path);
			if (node != NUMA_NO_NODE)
				break;
		}
		rcu_read_unlock();
		if (node == NUMA_NO_NODE || !node_online(node))
			return;
	}

	if (!zalloc_cpumask_var(&new_cpu_mask, GFP_KERNEL))
		return;

	mutex_lock(&resource->conf_update);
	if (resource->res_opts.cpu_mask[0] != 0 || cpumask_weight(resource->cpu_mask) != 1)
		goto out;

	cur = cpumask_first(resource->cpu_mask);
	on_irq_core = irq_cpu >= 0 &&
		cpumask_test_cpu(cur, topology_sibling_cpumask(irq_cpu));
	if (!on_irq_core && (cpu_to_node(cur) == node ||
			     drbd_resource_has_path_on_node(resource, cpu_to_node(cur))))
		goto out;

	/* Following the completions is bounded, to another core and to another
	 * node alike: the completions of multiple paths may alternate between
	 * CPUs.
	 */
	if (irq_cpu >= 0) {
		if (connection->net_irq_cpu_moves >= DRBD_NET_IRQ_CPU_MAX_MOVES)
			goto out;
		WRITE_ONCE(connection->net_irq_cpu_moves, connection->net_irq_cpu_moves + 1);
	}

	drbd_calc_cpu_mask(&new_cpu_mask, node, irq_cpu);
	if (cpumask_weight(new_cpu_mask) != 1 || cpumask_equal(new_cpu_mask, resource->cpu_mask))
		goto out;

	if (irq_cpu >= 0)
		drbd_info(resource, "Moving threads to CPU %u, NUMA node %d, network completions on CPU %d\n",
			  cpumask_first(new_cpu_mask), node, irq_cpu);
	else
		drbd_info(resource, "Moving threads to CPU %u, NUMA node %d of the network device\n",
			  cpumask_first(new_cpu_mask), node);
	cpumask_copy(resource->cpu_mask, new_cpu_mask);
	resource->worker.reset_cpu_mask = 1;
	rcu_read_lock();
	for_each_connection_rcu(c, resource) {
		c->receiver.reset_cpu_mask = 1;
		c->sender.reset_cpu_mask = 1;
	}
	rcu_read_unlock();
out:
	mutex_unlock(&resource->conf_update);
	free_cpumask_var(new_cpu_mask);
}

/**
 * drbd_thread_current_set_cpu() - modifies the cpu mask of the _current_ thread
 * @thi:	drbd_thread object
 *
 * call in the "main loop" of _all_ threads, no need for any mutex, current won't die
 * prematurely.
 */
void drbd_thread_current_set_cpu(struct drbd_thread *thi)
{
	struct drbd_resource *resource = thi->resource;
	struct task_struct *p = current;

	if (!thi->reset_cpu_mask)
		return;
	thi->reset_cpu_mask = 0;
	set_cpus_allowed_ptr(p, resource->cpu_mask);
}
#else
static inline void drbd_calc_cpu_mask(cpumask_var_t *cpu_mask, int node, int avoid_cpu) { }
#endif

static bool drbd_all_neighbor_secondary(struct drbd_device *device, u64 *authoritative_ptr)
{
	struct drbd_peer_device *peer_device;
	bool all_secondary = true;
	u64 authoritative = 0;
	int id;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (peer_device->repl_state[NOW] >= L_ESTABLISHED &&
		    peer_device->connection->peer_role[NOW] == R_PRIMARY) {
			all_secondary = false;
			id = peer_device->node_id;
			authoritative |= NODE_MASK(id);
		}
	}
	rcu_read_unlock();
	if (authoritative_ptr)
		*authoritative_ptr = authoritative;
	return all_secondary;
}

/* This function is supposed to have the same semantics as calc_device_stable() in drbd_state.c
   A primary is stable since it is authoritative.
   Unstable are neighbors of a primary and resync target nodes.
   Nodes further away from a primary are stable! */
bool drbd_device_stable(struct drbd_device *device, u64 *authoritative_ptr)
{
	struct drbd_resource *resource = device->resource;
	bool device_stable = true;

	if (resource->role[NOW] == R_PRIMARY)
		return true;

	if (!drbd_all_neighbor_secondary(device, authoritative_ptr))
		return false;

	return device_stable;
}

/*
 * drbd_header_size  -  size of a packet header
 *
 * The header size is a multiple of 8, so any payload following the header is
 * word aligned on 64-bit architectures.  (The bitmap send and receive code
 * relies on this.)
 */
unsigned int drbd_header_size(struct drbd_connection *connection)
{
	if (connection->agreed_pro_version >= 100) {
		BUILD_BUG_ON(!IS_ALIGNED(sizeof(struct p_header100), 8));
		return sizeof(struct p_header100); /* 16 */
	} else {
		BUILD_BUG_ON(sizeof(struct p_header80) !=
			     sizeof(struct p_header95));
		BUILD_BUG_ON(!IS_ALIGNED(sizeof(struct p_header80), 8));
		return sizeof(struct p_header80); /* 8 */
	}
}

static void prepare_header80(struct p_header80 *h, enum drbd_packet cmd, int size)
{
	h->magic   = cpu_to_be32(DRBD_MAGIC);
	h->command = cpu_to_be16(cmd);
	h->length  = cpu_to_be16(size - sizeof(struct p_header80));
}

static void prepare_header95(struct p_header95 *h, enum drbd_packet cmd, int size)
{
	h->magic   = cpu_to_be16(DRBD_MAGIC_BIG);
	h->command = cpu_to_be16(cmd);
	h->length = cpu_to_be32(size - sizeof(struct p_header95));
}

static void prepare_header100(struct p_header100 *h, enum drbd_packet cmd,
				      int size, int vnr)
{
	h->magic = cpu_to_be32(DRBD_MAGIC_100);
	h->volume = cpu_to_be16(vnr);
	h->command = cpu_to_be16(cmd);
	h->length = cpu_to_be32(size - sizeof(struct p_header100));
	h->pad = 0;
}

static void prepare_header(struct drbd_connection *connection, int vnr,
			   void *buffer, enum drbd_packet cmd, int size)
{
	if (connection->agreed_pro_version >= 100)
		prepare_header100(buffer, cmd, size, vnr);
	else if (connection->agreed_pro_version >= 95 &&
		 size > DRBD_MAX_SIZE_H80_PACKET)
		prepare_header95(buffer, cmd, size);
	else
		prepare_header80(buffer, cmd, size);
}

static void new_or_recycle_send_buffer_page(struct drbd_send_buffer *sbuf)
{
	while (1) {
		struct page *page;
		int count = page_count(sbuf->page);

		BUG_ON(count == 0);
		if (count == 1)
			goto have_page;

		page = alloc_page(GFP_NOIO | __GFP_NORETRY | __GFP_NOWARN);
		if (page) {
			put_page(sbuf->page);
			sbuf->page = page;
			goto have_page;
		}

		schedule_timeout_uninterruptible(HZ / 10);
	}
have_page:
	sbuf->unsent =
	sbuf->pos = page_address(sbuf->page);
}

static char * __must_check alloc_send_buffer(struct drbd_connection *connection, int size,
			       enum drbd_stream drbd_stream)
{
	struct drbd_send_buffer *sbuf = &connection->send_buffer[drbd_stream];
	char *page_start = page_address(sbuf->page);
	int err;

	if (sbuf->pos - page_start + size > PAGE_SIZE) {
		err = flush_send_buffer(connection, drbd_stream);
		if (err)
			return ERR_PTR(err);
		new_or_recycle_send_buffer_page(sbuf);
	}

	sbuf->allocated_size = size;
	sbuf->additional_size = 0;

	return sbuf->pos;
}

/* If we called alloc_send_buffer(), possibly indirectly via __conn_prepare_command(),
 * but then decide that we actually don't want to use it.
 */
static void cancel_send_buffer(struct drbd_connection *connection,
		enum drbd_stream drbd_stream)
{
	connection->send_buffer[drbd_stream].allocated_size = 0;
	connection->send_buffer[drbd_stream].additional_size = 0;
}

/* Only used the shrink the previously allocated size. */
static void resize_prepared_command(struct drbd_connection *connection,
				    enum drbd_stream drbd_stream,
				    int size)
{
	connection->send_buffer[drbd_stream].allocated_size =
		size + drbd_header_size(connection);
}

static void additional_size_command(struct drbd_connection *connection,
				    enum drbd_stream drbd_stream,
				    int additional_size)
{
	connection->send_buffer[drbd_stream].additional_size = additional_size;
}

void *__conn_prepare_command(struct drbd_connection *connection, int size,
				    enum drbd_stream drbd_stream)
{
	struct drbd_transport *transport = &connection->transport;
	int header_size;
	void *p;

	if (connection->cstate[NOW] < C_CONNECTING)
		return NULL;

	if (connection->send_buffer[drbd_stream].dead)
		return NULL;

	if (!transport->class->ops.stream_ok(transport, drbd_stream))
		return NULL;

	header_size = drbd_header_size(connection);
	p = alloc_send_buffer(connection, header_size + size, drbd_stream);
	if (IS_ERR(p))
		return NULL;
	return p + header_size;
}

/**
 * conn_prepare_command() - Allocate a send buffer for a packet/command
 * @connection: the connections the packet will be sent through
 * @size:	number of bytes to allocate
 * @drbd_stream: DATA_STREAM or CONTROL_STREAM
 *
 * This allocates a buffer with capacity to hold the header, and
 * the requested size. Upon success is return a pointer that points
 * to the first byte behind the header. The caller is expected to
 * call xxx_send_command() soon.
 */
void *conn_prepare_command(struct drbd_connection *connection, int size,
			   enum drbd_stream drbd_stream)
{
	void *p;

	mutex_lock(&connection->mutex[drbd_stream]);
	p = __conn_prepare_command(connection, size, drbd_stream);
	if (!p)
		mutex_unlock(&connection->mutex[drbd_stream]);

	return p;
}

/**
 * drbd_prepare_command() - Allocate a send buffer for a packet/command
 * @peer_device: the DRBD peer device the packet will be sent to
 * @size: number of bytes to allocate
 * @drbd_stream: DATA_STREAM or CONTROL_STREAM
 *
 * This allocates a buffer with capacity to hold the header, and
 * the requested size. Upon success is return a pointer that points
 * to the first byte behind the header. The caller is expected to
 * call xxx_send_command() soon.
 */
void *drbd_prepare_command(struct drbd_peer_device *peer_device, int size, enum drbd_stream drbd_stream)
{
	return conn_prepare_command(peer_device->connection, size, drbd_stream);
}

static int flush_send_buffer(struct drbd_connection *connection, enum drbd_stream drbd_stream)
{
	struct drbd_send_buffer *sbuf = &connection->send_buffer[drbd_stream];
	struct drbd_transport *transport = &connection->transport;
	struct drbd_transport_ops *tr_ops = &transport->class->ops;
	unsigned int flags, offset, size;
	int err;

	if (sbuf->dead)
		return -EIO;

	size = sbuf->pos - sbuf->unsent + sbuf->allocated_size;
	if (size == 0)
		return 0;

	if (drbd_stream == CONTROL_STREAM) {
		connection->ctl_packets++;
		if (check_add_overflow(connection->ctl_bytes, size, &connection->ctl_bytes)) {
			connection->ctl_bytes = size;
			connection->ctl_packets = 1;
		}
	}

	if (drbd_stream == DATA_STREAM) {
		rcu_read_lock();
		connection->transport.ko_count = rcu_dereference(connection->transport.net_conf)->ko_count;
		rcu_read_unlock();
	}

	flags = (connection->cstate[NOW] < C_CONNECTING ? MSG_DONTWAIT : 0) |
		(sbuf->additional_size ? MSG_MORE : 0);
	offset = sbuf->unsent - (char *)page_address(sbuf->page);
	err = tr_ops->send_page(transport, drbd_stream, sbuf->page, offset, size, flags);
	if (err)
		sbuf->dead = true;

	/* Advance past this range even when the send failed. send_page() may
	 * have put part of it on the wire, so it must not be sent a second
	 * time, and this stream is broken anyway. Retaining it would make
	 * every later flush retry it and fail again, until the next connect
	 * re-initializes the buffer.
	 */
	sbuf->unsent =
	sbuf->pos += sbuf->allocated_size;      /* send buffer submitted! */
	sbuf->allocated_size = 0;

	return err;
}

/*
 * SFLAG_FLUSH makes sure the packet (and everything queued in front
 * of it) gets sent immediately independently if it is currently
 * corked.
 *
 * This is used for P_PING, P_PING_ACK, P_TWOPC_PREPARE, P_TWOPC_ABORT,
 * P_TWOPC_YES, P_TWOPC_NO, P_TWOPC_RETRY and P_TWOPC_COMMIT.
 *
 * This quirk is necessary because it is corked while the worker
 * thread processes work items. When it stops processing items, it
 * uncorks. That works perfectly to coalesce ack packets etc..
 * A work item doing two-phase commits needs to override that behavior.
 */
#define SFLAG_FLUSH 0x10
#define DRBD_STREAM_FLAGS (SFLAG_FLUSH)

static inline enum drbd_stream extract_stream(int stream_and_flags)
{
	return stream_and_flags & ~DRBD_STREAM_FLAGS;
}

int __send_command(struct drbd_connection *connection, int vnr,
		   enum drbd_packet cmd, int stream_and_flags)
{
	enum drbd_stream drbd_stream = extract_stream(stream_and_flags);
	struct drbd_send_buffer *sbuf = &connection->send_buffer[drbd_stream];
	struct drbd_transport *transport = &connection->transport;
	struct drbd_transport_ops *tr_ops = &transport->class->ops;
	/* CORKED + drbd_stream is either DATA_CORKED or CONTROL_CORKED */
	bool corked = test_bit(CORKED + drbd_stream, &connection->flags);
	bool flush = stream_and_flags & SFLAG_FLUSH;
	int err;

	if (connection->cstate[NOW] < C_CONNECTING) {
		cancel_send_buffer(connection, drbd_stream);
		return -EIO;
	}
	prepare_header(connection, vnr, sbuf->pos, cmd,
		       sbuf->allocated_size + sbuf->additional_size);

	if (corked && !flush) {
		sbuf->pos += sbuf->allocated_size;
		sbuf->allocated_size = 0;
		err = 0;
	} else {
		err = flush_send_buffer(connection, drbd_stream);

		/* DRBD protocol "pings" are latency critical.
		 * This is supposed to trigger tcp_push_pending_frames() */
		if (!err && flush)
			tr_ops->hint(transport, drbd_stream, NODELAY);

	}

	return err;
}

void drbd_cork(struct drbd_connection *connection, enum drbd_stream stream)
{
	struct drbd_transport *transport = &connection->transport;
	struct drbd_transport_ops *tr_ops = &transport->class->ops;

	mutex_lock(&connection->mutex[stream]);
	set_bit(CORKED + stream, &connection->flags);
	/* only call into transport, if we expect it to work */
	if (connection->cstate[NOW] >= C_CONNECTING)
		tr_ops->hint(transport, stream, CORK);
	mutex_unlock(&connection->mutex[stream]);
}

int drbd_uncork(struct drbd_connection *connection, enum drbd_stream stream)
{
	struct drbd_transport *transport = &connection->transport;
	struct drbd_transport_ops *tr_ops = &transport->class->ops;
	int err;

	mutex_lock(&connection->mutex[stream]);
	/* Without a transport there is nothing to flush and nobody to tell.
	 * Dropping the cork state is all that is left to do, and reporting an
	 * error would only tell the caller about the connection we already
	 * know is gone.
	 */
	if (connection->cstate[NOW] < C_CONNECTING) {
		clear_bit(CORKED + stream, &connection->flags);
		mutex_unlock(&connection->mutex[stream]);
		return 0;
	}

	err = flush_send_buffer(connection, stream);
	if (!err) {
		clear_bit(CORKED + stream, &connection->flags);
		tr_ops->hint(transport, stream, UNCORK);
	}
	mutex_unlock(&connection->mutex[stream]);

	if (err)
		change_cstate(connection, C_NETWORK_FAILURE, CS_HARD);

	return err;
}

int send_command(struct drbd_connection *connection, int vnr,
		 enum drbd_packet cmd, int stream_and_flags)
{
	enum drbd_stream drbd_stream = extract_stream(stream_and_flags);
	int err;

	err = __send_command(connection, vnr, cmd, stream_and_flags);
	mutex_unlock(&connection->mutex[drbd_stream]);
	return err;
}

int drbd_send_command(struct drbd_peer_device *peer_device,
		      enum drbd_packet cmd, enum drbd_stream drbd_stream)
{
	return send_command(peer_device->connection, peer_device->device->vnr,
			    cmd, drbd_stream);
}

int drbd_send_disconnect(struct drbd_connection *connection)
{
	if (connection->agreed_pro_version < 118)
		return 0;

	if (!conn_prepare_command(connection, 0, DATA_STREAM))
		return -EIO;
	return send_command(connection, -1, P_DISCONNECT, DATA_STREAM | SFLAG_FLUSH);
}

int drbd_send_ping(struct drbd_connection *connection)
{
	if (!conn_prepare_command(connection, 0, CONTROL_STREAM))
		return -EIO;
	return send_command(connection, -1, P_PING, CONTROL_STREAM | SFLAG_FLUSH);
}

/*
 * send_ping_work and send_ping_ack_work run on global workqueues and do not
 * otherwise keep the connection alive. Take a connection reference for each
 * queued instance so the connection cannot be freed while a ping is still
 * pending or running
 */
void drbd_queue_ping(struct drbd_connection *connection)
{
	bool queued;

	kref_get(&connection->kref);
	kref_debug_get(&connection->kref_debug, 19);
	queued = schedule_work(&connection->send_ping_work);
	if (!queued) {
		kref_debug_put(&connection->kref_debug, 19);
		kref_put(&connection->kref, drbd_destroy_connection);
	}
}

void drbd_queue_ping_ack(struct drbd_connection *connection)
{
	bool queued;

	kref_get(&connection->kref);
	kref_debug_get(&connection->kref_debug, 19);
	queued = queue_work(ping_ack_sender, &connection->send_ping_ack_work);
	if (!queued) {
		kref_debug_put(&connection->kref_debug, 19);
		kref_put(&connection->kref, drbd_destroy_connection);
	}
}

void drbd_send_ping_ack_wf(struct work_struct *ws)
{
	struct drbd_connection *connection =
		container_of(ws, struct drbd_connection, send_ping_ack_work);
	int err;

	err = conn_prepare_command(connection, 0, CONTROL_STREAM) ? 0 : -EIO;
	if (!err)
		err = send_command(connection, -1, P_PING_ACK, CONTROL_STREAM | SFLAG_FLUSH);
	if (err)
		change_cstate(connection, C_NETWORK_FAILURE, CS_HARD);

	kref_debug_put(&connection->kref_debug, 19);
	kref_put(&connection->kref, drbd_destroy_connection);
}

int drbd_send_peer_ack(struct drbd_connection *connection, u64 mask, u64 dagtag_sector)
{
	struct p_peer_ack *p;

	p = conn_prepare_command(connection, sizeof(*p), CONTROL_STREAM);
	if (!p)
		return -EIO;
	p->mask = cpu_to_be64(mask);
	p->dagtag = cpu_to_be64(dagtag_sector);

	return send_command(connection, -1, P_PEER_ACK, CONTROL_STREAM);
}

int drbd_send_sync_param(struct drbd_peer_device *peer_device)
{
	struct p_rs_param_95 *p;
	int size;
	const int apv = peer_device->connection->agreed_pro_version;
	enum drbd_packet cmd;
	struct drbd_net_conf *nc;
	struct drbd_peer_device_conf *pdc;

	cmd = apv >= 89 ? P_SYNC_PARAM89 : P_SYNC_PARAM;

	/* The code below fills in all of struct p_rs_param_95, so reserve
	 * that much. The packet is trimmed to the size of the agreed protocol
	 * version before it is sent.
	 */
	p = drbd_prepare_command(peer_device, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;

	/* initialize verify_alg and csums_alg */
	memset(p->verify_alg, 0, sizeof(p->verify_alg));
	memset(p->csums_alg, 0, sizeof(p->csums_alg));

	rcu_read_lock();
	nc = rcu_dereference(peer_device->connection->transport.net_conf);

	if (get_ldev(peer_device->device)) {
		pdc = rcu_dereference(peer_device->conf);
		/* These values will be ignored by peers running DRBD 9.2+, but
		 * we have to send something, so send the real values. We
		 * cannot omit the entire packet because we must verify that
		 * the algorithms match. */
		p->resync_rate = cpu_to_be32(pdc->resync_rate);
		p->c_plan_ahead = cpu_to_be32(pdc->c_plan_ahead);
		p->c_delay_target = cpu_to_be32(pdc->c_delay_target);
		p->c_fill_target = cpu_to_be32(pdc->c_fill_target);
		p->c_max_rate = cpu_to_be32(pdc->c_max_rate);
		put_ldev(peer_device->device);
	} else {
		p->resync_rate = cpu_to_be32(DRBD_RESYNC_RATE_DEF);
		p->c_plan_ahead = cpu_to_be32(DRBD_C_PLAN_AHEAD_DEF);
		p->c_delay_target = cpu_to_be32(DRBD_C_DELAY_TARGET_DEF);
		p->c_fill_target = cpu_to_be32(DRBD_C_FILL_TARGET_DEF);
		p->c_max_rate = cpu_to_be32(DRBD_C_MAX_RATE_DEF);
	}

	if (apv >= 88)
		strscpy(p->verify_alg, nc->verify_alg);
	if (apv >= 89)
		strscpy(p->csums_alg, nc->csums_alg);
	rcu_read_unlock();

	size = apv <= 87 ? sizeof(struct p_rs_param)
		: apv == 88 ? sizeof(struct p_rs_param)
			+ strlen(p->verify_alg) + 1
		: apv <= 94 ? sizeof(struct p_rs_param_89)
		: /* apv >= 95 */ sizeof(struct p_rs_param_95);
	resize_prepared_command(peer_device->connection, DATA_STREAM, size);

	return drbd_send_command(peer_device, cmd, DATA_STREAM);
}

/* Call after drbd_send_sync_param() succeeded. A peer with established
 * replication adopts the verify-alg we advertise, see receive_SyncParam().
 */
void drbd_record_peer_verify_alg(struct drbd_peer_device *peer_device)
{
	struct drbd_connection *connection = peer_device->connection;

	lockdep_assert_held(&connection->resource->conf_update);
	if (connection->agreed_pro_version >= 88 &&
	    peer_device->repl_state[NOW] != L_OFF)
		strscpy(connection->peer_verify_alg,
			connection->transport.net_conf->verify_alg,
			sizeof(connection->peer_verify_alg));
}

int __drbd_send_protocol(struct drbd_connection *connection, enum drbd_packet cmd)
{
	struct p_protocol *p;
	struct drbd_net_conf *nc;
	size_t integrity_alg_len;
	int size, cf;

	if (test_bit(CONN_DRY_RUN, &connection->flags) && connection->agreed_pro_version < 92) {
		clear_bit(CONN_DRY_RUN, &connection->flags);
		drbd_err(connection, "--dry-run is not supported by peer");
		return -EOPNOTSUPP;
	}

	size = sizeof(*p);
	rcu_read_lock();
	nc = rcu_dereference(connection->transport.net_conf);
	if (connection->agreed_pro_version >= 87) {
		integrity_alg_len = strlen(nc->integrity_alg) + 1;
		size += integrity_alg_len;
	}
	rcu_read_unlock();

	p = __conn_prepare_command(connection, size, DATA_STREAM);
	if (!p)
		return -EIO;

	rcu_read_lock();
	nc = rcu_dereference(connection->transport.net_conf);

	p->protocol      = cpu_to_be32(nc->wire_protocol);
	p->after_sb_0p   = cpu_to_be32(nc->after_sb_0p);
	p->after_sb_1p   = cpu_to_be32(nc->after_sb_1p);
	p->after_sb_2p   = cpu_to_be32(nc->after_sb_2p);
	p->two_primaries = cpu_to_be32(nc->two_primaries);
	cf = 0;
	if (test_bit(CONN_DISCARD_MY_DATA, &connection->flags))
		cf |= CF_DISCARD_MY_DATA;
	if (test_bit(CONN_DRY_RUN, &connection->flags))
		cf |= CF_DRY_RUN;
	p->conn_flags    = cpu_to_be32(cf);

	if (connection->agreed_pro_version >= 87)
		strscpy(p->integrity_alg, nc->integrity_alg, integrity_alg_len);
	rcu_read_unlock();

	return __send_command(connection, -1, cmd, DATA_STREAM);
}

static int _drbd_send_uuids(struct drbd_peer_device *peer_device, u64 uuid_flags)
{
	struct drbd_device *device = peer_device->device;
	struct p_uuids *p;
	int i;

	if (!get_ldev_if_state(device, D_NEGOTIATING))
		return 0;

	p = drbd_prepare_command(peer_device, sizeof(*p), DATA_STREAM);
	if (!p) {
		put_ldev(device);
		return -EIO;
	}

	spin_lock_irq(&device->ldev->md.uuid_lock);
	p->current_uuid = cpu_to_be64(drbd_current_uuid(device));
	p->bitmap_uuid = cpu_to_be64(drbd_bitmap_uuid(peer_device));
	for (i = 0; i < ARRAY_SIZE(p->history_uuids); i++)
		p->history_uuids[i] = cpu_to_be64(drbd_history_uuid(device, i));
	spin_unlock_irq(&device->ldev->md.uuid_lock);

	peer_device->comm_bm_set = drbd_bm_total_weight(peer_device);
	p->dirty_bits = cpu_to_be64(peer_device->comm_bm_set);

	if (test_bit(DISCARD_MY_DATA, peer_device->flags))
		uuid_flags |= UUID_FLAG_DISCARD_MY_DATA;
	if (test_bit(CRASHED_PRIMARY, &device->flags))
		uuid_flags |= UUID_FLAG_CRASHED_PRIMARY;
	if (!drbd_md_test_flag(device->ldev, MDF_CONSISTENT))
		uuid_flags |= UUID_FLAG_INCONSISTENT;

	/* Silently mask out any "too recent" flags,
	 * we cannot communicate those in old DRBD
	 * protocol versions. */
	uuid_flags &= UUID_FLAG_MASK_COMPAT_84;

	peer_device->comm_uuid_flags = uuid_flags;
	p->uuid_flags = cpu_to_be64(uuid_flags);

	put_ldev(device);

	return drbd_send_command(peer_device, P_UUIDS, DATA_STREAM);
}

/* Does a slot other than the peer's own differ from what the last P_UUIDS110
 * to the peer said? The peer decides from what was sent.
 */
bool drbd_sent_bitmap_slots_changed(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	int day0 = READ_ONCE(peer_device->comm_day0_node_id);
	int i;

	for (i = 0; i < DRBD_NODE_ID_MAX; i++) {
		bool sent_now;
		u64 now;

		if (i == device->ldev->md.node_id || i == peer_device->node_id)
			continue;
		sent_now = test_bit(__MDF_HAVE_BITMAP, &peer_md[i].flags) ||
			test_bit(__MDF_NODE_EXISTS, &peer_md[i].flags) ||
			(i == day0 && peer_md[i].bitmap_uuid);
		now = sent_now ? peer_md[i].bitmap_uuid : 0;
		if (now != peer_device->comm_bitmap_uuids[i])
			return true;
	}
	return false;
}

static u64 __bitmap_uuid(struct drbd_device *device, int node_id)
{
	struct drbd_peer_device *peer_device;
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	u64 bitmap_uuid = peer_md[node_id].bitmap_uuid;

	/* Sending a bitmap_uuid of 0 means that we are in sync with that peer.
	   The recipient of this message might use this assumption to throw away it's
	   bitmap to that peer.

	   Send -1 instead if we are (resync target from that peer) not at the same
	   current uuid.
	   This corner case is relevant if we finish resync from an UpToDate peer first,
	   and the second resync (which was paused first) is from an Outdated node.
	   And that second resync gets canceled by the resync target due to the first
	   resync finished successfully.

	   Exceptions to the above are when the peer's UUID is not known yet
	 */

	rcu_read_lock();
	peer_device = peer_device_by_node_id(device, node_id);
	if (peer_device) {
		enum drbd_repl_state repl_state = peer_device->repl_state[NOW];

		if (bitmap_uuid == 0 &&
		    (repl_state == L_SYNC_TARGET || repl_state == L_PAUSED_SYNC_T) &&
		    peer_device->current_uuid != 0 &&
		    (peer_device->current_uuid & ~UUID_PRIMARY) !=
		    (drbd_current_uuid(device) & ~UUID_PRIMARY))
			bitmap_uuid = -1;
	}
	rcu_read_unlock();

	return bitmap_uuid;
}

u64 drbd_collect_local_uuid_flags(struct drbd_peer_device *peer_device, u64 *authoritative_mask)
{
	struct drbd_device *device = peer_device->device;
	u64 uuid_flags = 0;

	if (test_bit(DISCARD_MY_DATA, peer_device->flags))
		uuid_flags |= UUID_FLAG_DISCARD_MY_DATA;
	if (test_bit(CRASHED_PRIMARY, &device->flags))
		uuid_flags |= UUID_FLAG_CRASHED_PRIMARY;
	if (!drbd_md_test_flag(device->ldev, MDF_CONSISTENT))
		uuid_flags |= UUID_FLAG_INCONSISTENT;
	if (test_bit(RECONNECT, &peer_device->connection->flags))
		uuid_flags |= UUID_FLAG_RECONNECT;
	if (test_bit(PRIMARY_LOST_QUORUM, &device->flags))
		uuid_flags |= UUID_FLAG_PRIMARY_LOST_QUORUM;
	if (drbd_device_stable(device, authoritative_mask))
		uuid_flags |= UUID_FLAG_STABLE;
	if (peer_device->connection->agreed_pro_version >= 125 &&
	    drbd_bitmap_slot_decides(peer_device))
		uuid_flags |= UUID_FLAG_BITMAP_AUTHORITATIVE;

	return uuid_flags;
}

/* sets UUID_FLAG_SYNC_TARGET on uuid_flags as appropriate (may be NULL) */
u64 drbd_resolved_uuid(struct drbd_peer_device *peer_device_base, u64 *uuid_flags)
{
	struct drbd_device *device = peer_device_base->device;
	struct drbd_peer_device *peer_device;
	u64 uuid = drbd_current_uuid(device);

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (peer_device->node_id == peer_device_base->node_id)
			continue;
		if (peer_device->repl_state[NOW] == L_SYNC_TARGET) {
			uuid = peer_device->current_uuid;
			if (uuid_flags)
				*uuid_flags |= UUID_FLAG_SYNC_TARGET;
			break;
		}
	}
	rcu_read_unlock();

	return uuid;
}

static int _drbd_send_uuids110(struct drbd_peer_device *peer_device, u64 uuid_flags, u64 node_mask)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_peer_md *peer_md;
	struct p_uuids110 *p;
	int i, pos = 0, day0 = -1, sent_day0 = -1;
	u64 local_uuid_flags = 0, authoritative_mask, bitmap_uuids_mask = 0;
	int p_size = sizeof(*p);

	if (!get_ldev_if_state(device, D_NEGOTIATING)) {
		WRITE_ONCE(peer_device->comm_day0_node_id, -1);
		return drbd_send_current_uuid(peer_device,
					      diskless_primary_present_current_uuid(peer_device),
					      drbd_weak_nodes_device(device));
	}

	peer_md = device->ldev->md.peers;

	p_size += (DRBD_PEERS_MAX + HISTORY_UUIDS) * sizeof(p->other_uuids[0]);
	p = drbd_prepare_command(peer_device, p_size, DATA_STREAM);
	if (!p) {
		put_ldev(device);
		return -EIO;
	}

	spin_lock_irq(&device->ldev->md.uuid_lock);
	peer_device->comm_current_uuid = drbd_resolved_uuid(peer_device, &local_uuid_flags);
	p->current_uuid = cpu_to_be64(peer_device->comm_current_uuid);

	/* Advertise an unallocated day0 bitmap slot only if we actually have
	 * one. drbd_find_bitmap_by_uuid() considers only the one we sent.
	 */
	if (peer_device->connection->agreed_pro_version >= 116 &&
	    drbd_unallocated_index(device->ldev) != -1)
		day0 = drbd_day0_node_id(&device->ldev->md, peer_device->node_id);
	for (i = 0; i < DRBD_NODE_ID_MAX; i++) {
		u64 val = __bitmap_uuid(device, i);
		bool send_this = test_bit(__MDF_HAVE_BITMAP, &peer_md[i].flags) ||
			test_bit(__MDF_NODE_EXISTS, &peer_md[i].flags);
		if (i == day0 && val) {
			send_this = true;
			sent_day0 = i;
			uuid_flags |= (u64)i << UUID_FLAG_UNALLOC_SHIFT;
			uuid_flags |= UUID_FLAG_HAS_UNALLOC;
		}
		peer_device->comm_bitmap_uuids[i] = send_this ? peer_md[i].bitmap_uuid : 0;
		if (send_this) {
			bitmap_uuids_mask |= NODE_MASK(i);
			p->other_uuids[pos++] = cpu_to_be64(val);
		}
	}
	WRITE_ONCE(peer_device->comm_day0_node_id, sent_day0);
	peer_device->comm_bitmap_uuid = drbd_bitmap_uuid(peer_device);

	for (i = 0; i < HISTORY_UUIDS; i++)
		p->other_uuids[pos++] = cpu_to_be64(drbd_history_uuid(device, i));
	uuid_flags |= (u64)device->ldev->md.history_ordered << UUID_FLAG_HISTORY_ORDERED_SHIFT;
	spin_unlock_irq(&device->ldev->md.uuid_lock);

	p->bitmap_uuids_mask = cpu_to_be64(bitmap_uuids_mask);

	peer_device->comm_bm_set = drbd_bm_total_weight(peer_device);
	p->dirty_bits = cpu_to_be64(peer_device->comm_bm_set);
	local_uuid_flags |= drbd_collect_local_uuid_flags(peer_device, &authoritative_mask);
	peer_device->comm_uuid_flags = local_uuid_flags;
	uuid_flags |= local_uuid_flags;
	if (uuid_flags & UUID_FLAG_STABLE) {
		p->node_mask = cpu_to_be64(node_mask);
	} else {
		D_ASSERT(peer_device, node_mask == 0);
		p->node_mask = cpu_to_be64(authoritative_mask);
	}

	p->uuid_flags = cpu_to_be64(uuid_flags);

	put_ldev(device);

	p_size = sizeof(*p) +
		(hweight64(bitmap_uuids_mask) + HISTORY_UUIDS) * sizeof(p->other_uuids[0]);
	resize_prepared_command(peer_device->connection, DATA_STREAM, p_size);
	return drbd_send_command(peer_device, P_UUIDS110, DATA_STREAM);
}

int drbd_send_uuids(struct drbd_peer_device *peer_device, u64 uuid_flags, u64 node_mask)
{
	if (peer_device->connection->agreed_pro_version >= 110)
		return _drbd_send_uuids110(peer_device, uuid_flags, node_mask);
	else
		return _drbd_send_uuids(peer_device, uuid_flags);
}

void drbd_print_uuids(struct drbd_peer_device *peer_device, const char *text)
{
	struct drbd_device *device = peer_device->device;

	if (get_ldev_if_state(device, D_NEGOTIATING)) {
		drbd_info(peer_device, "%s %016llX:%016llX:%016llX:%016llX\n",
			  text,
			  (unsigned long long)drbd_current_uuid(device),
			  (unsigned long long)drbd_bitmap_uuid(peer_device),
			  (unsigned long long)drbd_history_uuid(device, 0),
			  (unsigned long long)drbd_history_uuid(device, 1));
		put_ldev(device);
	} else {
		drbd_info(peer_device, "%s exposed data uuid: %016llX\n",
			  text,
			  (unsigned long long)device->exposed_data_uuid);
	}
}

int drbd_send_current_uuid(struct drbd_peer_device *peer_device, u64 current_uuid, u64 weak_nodes)
{
	struct p_current_uuid *p;

	p = drbd_prepare_command(peer_device, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;

	peer_device->comm_current_uuid = current_uuid;
	p->uuid = cpu_to_be64(current_uuid);
	p->weak_nodes = cpu_to_be64(weak_nodes);
	return drbd_send_command(peer_device, P_CURRENT_UUID, DATA_STREAM);
}

void drbd_gen_and_send_sync_uuid(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct p_uuid *p;
	u64 uuid;

	D_ASSERT(device, device->disk_state[NOW] == D_UP_TO_DATE);

	down_write(&device->uuid_sem);
	uuid = drbd_bitmap_uuid(peer_device);
	if (uuid && uuid != UUID_JUST_CREATED)
		uuid = uuid + UUID_NEW_BM_OFFSET;
	else
		uuid = get_random_u64();
	drbd_uuid_set_bitmap(peer_device, uuid);
	drbd_print_uuids(peer_device, "updated sync UUID");
	drbd_md_sync(device);
	downgrade_write(&device->uuid_sem);

	p = drbd_prepare_command(peer_device, sizeof(*p), DATA_STREAM);
	if (p) {
		p->uuid = cpu_to_be64(uuid);
		drbd_send_command(peer_device, P_SYNC_UUID, DATA_STREAM);
	}
	up_read(&device->uuid_sem);
}

int drbd_send_sizes(struct drbd_peer_device *peer_device,
		    uint64_t u_size_diskless, enum dds_flags flags)
{
	struct drbd_connection *connection = peer_device->connection;
	struct drbd_device *device = peer_device->device;
	struct p_sizes *p;
	sector_t d_size, u_size;
	int q_order_type;
	unsigned int max_bio_size;
	unsigned int packet_size;

	/* The code below fills in p->qlim unconditionally, so reserve room
	 * for it. Peers without DRBD_FF_WSAME do not get it on the wire.
	 */
	packet_size = sizeof(*p) + sizeof(p->qlim[0]);
	p = drbd_prepare_command(peer_device, packet_size, DATA_STREAM);
	if (!p)
		return -EIO;

	memset(p, 0, packet_size);
	if (!(connection->agreed_features & DRBD_FF_WSAME))
		resize_prepared_command(connection, DATA_STREAM, sizeof(*p));
	if (get_ldev_if_state(device, D_NEGOTIATING)) {
		struct block_device *bdev = device->ldev->backing_bdev;
		struct request_queue *q = bdev_get_queue(bdev);

		d_size = drbd_get_max_capacity(device, device->ldev, false);
		rcu_read_lock();
		u_size = rcu_dereference(device->ldev->disk_conf)->disk_size;
		rcu_read_unlock();
		q_order_type = drbd_queue_order_type(device);
		max_bio_size = queue_max_hw_sectors(q) << 9;
		max_bio_size = min(max_bio_size, DRBD_MAX_BIO_SIZE);
		p->qlim->physical_block_size =
			cpu_to_be32(bdev_physical_block_size(bdev));
		p->qlim->logical_block_size =
			cpu_to_be32(bdev_logical_block_size(bdev));
		p->qlim->alignment_offset =
			cpu_to_be32(bdev_alignment_offset(bdev));
		p->qlim->io_min = cpu_to_be32(bdev_io_min(bdev));
		p->qlim->io_opt = cpu_to_be32(bdev_io_opt(bdev));
		p->qlim->discard_enabled = !!bdev_max_discard_sectors(bdev);
		p->qlim->write_same_capable = 0;
		if (connection->agreed_features & DRBD_FF_BM_BLOCK_SHIFT)
			p->qlim->bm_block_shift_minus_12 =
				device->bitmap->bm_block_shift - BM_BLOCK_SHIFT_4k;
		put_ldev(device);
	} else {
		struct request_queue *q = device->rq_queue;

		p->qlim->physical_block_size =
			cpu_to_be32(queue_physical_block_size(q));
		p->qlim->logical_block_size =
			cpu_to_be32(queue_logical_block_size(q));
		p->qlim->alignment_offset = 0;
		p->qlim->io_min = cpu_to_be32(queue_io_min(q));
		p->qlim->io_opt = cpu_to_be32(queue_io_opt(q));
		p->qlim->discard_enabled = 0;
		p->qlim->write_same_capable = 0;

		d_size = 0;
		u_size = u_size_diskless;
		q_order_type = QUEUE_ORDERED_NONE;
		max_bio_size = DRBD_MAX_BIO_SIZE; /* ... multiple BIOs per peer_request */
	}

	if (connection->agreed_pro_version <= 94)
		max_bio_size = min(max_bio_size, DRBD_MAX_SIZE_H80_PACKET);
	else if (connection->agreed_pro_version < 100)
		max_bio_size = min(max_bio_size, DRBD_MAX_BIO_SIZE_P95);

	/* 9.0.4 bumped pro_version to 112 and introduced 2PC resizes */
	if (connection->agreed_pro_version >= 112)
		d_size = drbd_partition_data_capacity(device);

	p->d_size = cpu_to_be64(d_size);
	p->u_size = cpu_to_be64(u_size);
	/*
	TODO verify: this may be needed for v8 compatibility still.
	p->c_size = cpu_to_be64(trigger_reply ? 0 : get_capacity(device->vdisk));
	*/
	p->c_size = cpu_to_be64(get_capacity(device->vdisk));
	p->max_bio_size = cpu_to_be32(max_bio_size);
	p->queue_order_type = cpu_to_be16(q_order_type);
	p->dds_flags = cpu_to_be16(flags);

	return drbd_send_command(peer_device, P_SIZES, DATA_STREAM);
}

int drbd_send_current_state(struct drbd_peer_device *peer_device)
{
	return drbd_send_state(peer_device, drbd_get_peer_device_state(peer_device, NOW));
}

static int send_state(struct drbd_connection *connection, int vnr, union drbd_state state)
{
	struct p_state *p;

	p = conn_prepare_command(connection, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;

	if (connection->agreed_pro_version < 110)
		drbd_disk_states_to_84(&state);

	p->state = cpu_to_be32(state.i); /* Within the send mutex */
	return send_command(connection, vnr, P_STATE, DATA_STREAM);
}

int conn_send_state(struct drbd_connection *connection, union drbd_state state)
{
	BUG_ON(connection->agreed_pro_version < 100);
	return send_state(connection, -1, state);
}

/**
 * drbd_send_state() - Sends the drbd state to the peer
 * @peer_device: Peer DRBD device to send the state to.
 * @state: state to send
 */
int drbd_send_state(struct drbd_peer_device *peer_device, union drbd_state state)
{
	/* Announcing what the peer announced already cannot resolve; reconnect */
	if (peer_device->connection->agreed_pro_version >= 110 &&
	    repl_states_conflict(state.conn, READ_ONCE(peer_device->last_repl_state))) {
		drbd_peer_device_post_work(peer_device, REPL_STATE_CONFLICT);
		return -EPROTO;
	}

	peer_device->comm_state = state;
	return send_state(peer_device->connection, peer_device->device->vnr, state);
}

/**
 * drbd_send_uuids_peer_attach() - Send P_UUIDS and P_STATE for a peer attach
 * @peer_device: Peer DRBD device that attached.
 *
 * The worker and the receiver both call this; whichever clears
 * SEND_UUIDS_PEER_ATTACH first does the sending. The mutex covers the
 * clear and the sends, so when this returns, P_UUIDS has been sent and
 * comm_bm_set and comm_uuid_flags hold what the peer decides on, no
 * matter which thread sent them.
 *
 * The state is read after the flag is cleared, so it includes the state
 * change that set the flag. A worker item queued for an earlier attach
 * that clears the flag of a later one therefore sends a state that
 * matches the later attach, not its own stale one.
 */
void drbd_send_uuids_peer_attach(struct drbd_peer_device *peer_device)
{
	mutex_lock(&peer_device->peer_attach_send_mutex);
	if (test_and_clear_bit(SEND_UUIDS_PEER_ATTACH, peer_device->flags)) {
		drbd_send_uuids(peer_device, 0, 0);
		drbd_send_current_state(peer_device);
	}
	mutex_unlock(&peer_device->peer_attach_send_mutex);
}

int conn_send_state_req(struct drbd_connection *connection, int vnr, enum drbd_packet cmd,
			union drbd_state mask, union drbd_state val)
{
	struct p_req_state *p;

	/* Protocols before version 100 only support one volume and connection.
	 * All state change requests are via P_STATE_CHG_REQ. */
	if (connection->agreed_pro_version < 100)
		cmd = P_STATE_CHG_REQ;

	p = conn_prepare_command(connection, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;

	/* Only val holds disk states; mask.disk and mask.pdsk are bit masks. */
	if (connection->agreed_pro_version < 110)
		drbd_disk_states_to_84(&val);

	p->mask = cpu_to_be32(mask.i);
	p->val = cpu_to_be32(val.i);

	return send_command(connection, vnr, cmd, DATA_STREAM);
}

/* A relay passes fwd, the request as received, to send its appended bytes on
 * unchanged. Without fwd, only the initiator sends appended fields, from twopc.
 */
int conn_send_twopc_request(struct drbd_connection *connection, struct twopc_request *request,
			    const struct twopc_state *twopc, const u8 *fwd, unsigned int fwd_size)
{
	struct drbd_resource *resource = connection->resource;
	unsigned int size = TWOPC_REQUEST_V2_SIZE;
	struct p_twopc_request *p;

	dynamic_drbd_dbg(connection, "Sending %s request for state change %u\n",
			 drbd_packet_name(request->cmd),
			 request->tid);

	if (connection->agreed_features & DRBD_FF_2PC_V3) {
		if (fwd)
			size = fwd_size;
		else if (request->initiator_node_id == resource->res_opts.node_id)
			size = sizeof(*p);
	}
	p = conn_prepare_command(connection, size, DATA_STREAM);
	if (!p)
		return -EIO;
	/* Not every variant fills the trailing union (P_TWOPC_PREP_RSZ). */
	memset(p, 0, fwd ? TWOPC_REQUEST_V2_SIZE : size);
	if (fwd)
		memcpy((u8 *)p + TWOPC_REQUEST_V2_SIZE, fwd + TWOPC_REQUEST_V2_SIZE,
		       size - TWOPC_REQUEST_V2_SIZE);
	p->tid = cpu_to_be32(request->tid);
	if (connection->agreed_features & DRBD_FF_2PC_V2) {
		p->flags = cpu_to_be32(TWOPC_HAS_FLAGS | request->flags);
		p->s8_initiator_node_id = request->initiator_node_id;
		p->s8_target_node_id = request->target_node_id;
	} else {
		p->u32_initiator_node_id = cpu_to_be32(request->initiator_node_id);
		p->u32_target_node_id = cpu_to_be32(request->target_node_id);
	}
	p->nodes_to_reach = cpu_to_be64(request->nodes_to_reach);
	switch (twopc->type) {
	case TWOPC_STATE_CHANGE:
		if (request->cmd == P_TWOPC_PREPARE) {
			p->mask = cpu_to_be32(twopc->state_change.mask.i);
			p->val = cpu_to_be32(twopc->state_change.val.i);
		} else { /* P_TWOPC_COMMIT */
			p->primary_nodes = cpu_to_be64(twopc->state_change.primary_nodes);
			if (request->flags & TWOPC_HAS_REACHABLE &&
			    connection->agreed_features & DRBD_FF_2PC_V2) {
				p->reachable_nodes = cpu_to_be64(
					twopc->state_change.reachable_nodes);
			} else {
				p->mask = cpu_to_be32(twopc->state_change.mask.i);
				p->val = cpu_to_be32(twopc->state_change.val.i);
			}
		}
		break;
	case TWOPC_RESIZE:
		if (request->cmd == P_TWOPC_PREP_RSZ) {
			p->user_size = cpu_to_be64(twopc->resize.user_size);
			p->dds_flags = cpu_to_be16(twopc->resize.dds_flags);
		} else { /* P_TWOPC_COMMIT */
			p->diskful_primary_nodes =
				cpu_to_be64(twopc->resize.diskful_primary_nodes);
			p->exposed_size = cpu_to_be64(twopc->resize.new_size);
		}
	}
	return send_command(connection, request->vnr, request->cmd, DATA_STREAM | SFLAG_FLUSH);
}

void drbd_send_sr_reply(struct drbd_connection *connection, int vnr, enum drbd_state_rv retcode)
{
	struct p_req_state_reply *p;

	p = conn_prepare_command(connection, sizeof(*p), CONTROL_STREAM);
	if (p) {
		enum drbd_packet cmd = P_STATE_CHG_REPLY;

		if (connection->agreed_pro_version >= 100 && vnr < 0)
			cmd = P_CONN_ST_CHG_REPLY;

		p->retcode = cpu_to_be32(retcode);
		send_command(connection, vnr, cmd, CONTROL_STREAM);
	}
}

void drbd_send_twopc_reply(struct drbd_connection *connection,
			   enum drbd_packet cmd, struct twopc_reply *reply)
{
	unsigned int size = TWOPC_REPLY_V2_SIZE;
	struct p_twopc_reply *p;

	if (connection->agreed_features & DRBD_FF_2PC_V3)
		size = sizeof(*p);
	p = conn_prepare_command(connection, size, CONTROL_STREAM);
	if (p) {
		if (size > TWOPC_REPLY_V2_SIZE)
			memcpy(p->or_merged, reply->or_merged, sizeof(p->or_merged));
		p->tid = cpu_to_be32(reply->tid);
		p->initiator_node_id = cpu_to_be32(reply->initiator_node_id);
		p->reachable_nodes = cpu_to_be64(reply->reachable_nodes);
		switch (connection->resource->twopc.type) {
		case TWOPC_STATE_CHANGE:
			p->primary_nodes = cpu_to_be64(reply->primary_nodes);
			p->weak_nodes = cpu_to_be64(reply->weak_nodes);
			break;
		case TWOPC_RESIZE:
			p->diskful_primary_nodes = cpu_to_be64(reply->diskful_primary_nodes);
			p->max_possible_size = cpu_to_be64(reply->max_possible_size);
			break;
		}
		send_command(connection, reply->vnr, cmd, CONTROL_STREAM | SFLAG_FLUSH);
	}
}

void drbd_send_peers_in_sync(struct drbd_peer_device *peer_device, u64 mask, sector_t sector, int size)
{
	struct p_peer_block_desc *p;

	p = drbd_prepare_command(peer_device, sizeof(*p), CONTROL_STREAM);
	if (p) {
		p->sector = cpu_to_be64(sector);
		p->mask = cpu_to_be64(mask);
		p->size = cpu_to_be32(size);
		p->pad = 0;
		drbd_send_command(peer_device, P_PEERS_IN_SYNC, CONTROL_STREAM);
	}
}

int drbd_send_peer_dagtag(struct drbd_connection *connection, struct drbd_connection *lost_peer)
{
	struct p_peer_dagtag *p;

	p = conn_prepare_command(connection, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;

	p->dagtag = cpu_to_be64(atomic64_read(&lost_peer->last_dagtag_sector));
	p->node_id = cpu_to_be32(lost_peer->peer_node_id);

	return send_command(connection, -1, P_PEER_DAGTAG, DATA_STREAM);
}

int drbd_send_flush_requests(struct drbd_connection *connection, u64 flush_sequence)
{
	struct p_flush_requests *p;

	p = conn_prepare_command(connection, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;

	p->flush_sequence = cpu_to_be64(flush_sequence);

	return send_command(connection, -1, P_FLUSH_REQUESTS, DATA_STREAM);
}

int drbd_send_flush_forward(struct drbd_connection *connection, u64 flush_sequence,
		int initiator_node_id)
{
	struct p_flush_forward *p;

	p = conn_prepare_command(connection, sizeof(*p), CONTROL_STREAM);
	if (!p)
		return -EIO;

	p->flush_sequence = cpu_to_be64(flush_sequence);
	p->initiator_node_id = cpu_to_be32(initiator_node_id);

	return send_command(connection, -1, P_FLUSH_FORWARD, CONTROL_STREAM);
}

int drbd_send_flush_requests_ack(struct drbd_connection *connection, u64 flush_sequence,
		int primary_node_id)
{
	struct p_flush_ack *p;

	p = conn_prepare_command(connection, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;

	p->flush_sequence = cpu_to_be64(flush_sequence);
	p->primary_node_id = cpu_to_be32(primary_node_id);

	return send_command(connection, -1, P_FLUSH_REQUESTS_ACK, DATA_STREAM);
}

int drbd_send_enable_replication_next(struct drbd_peer_device *peer_device)
{
	struct p_enable_replication *p;
	struct drbd_peer_device_conf *pdc;
	bool resync_without_replication;

	set_bit(PEER_REPLICATION_NEXT, peer_device->flags);
	if (!(peer_device->connection->agreed_features & DRBD_FF_RESYNC_WITHOUT_REPLICATION))
		return 0;

	p = drbd_prepare_command(peer_device, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;

	rcu_read_lock();
	pdc = rcu_dereference(peer_device->conf);
	resync_without_replication = pdc->resync_without_replication;
	rcu_read_unlock();

	if (resync_without_replication)
		clear_bit(PEER_REPLICATION_NEXT, peer_device->flags);

	p->enable = !resync_without_replication;
	p->_pad1 = 0;
	p->_pad2 = 0;

	return drbd_send_command(peer_device, P_ENABLE_REPLICATION_NEXT, DATA_STREAM);
}

int drbd_send_enable_replication(struct drbd_peer_device *peer_device, bool enable)
{
	struct p_enable_replication *p;

	p = drbd_prepare_command(peer_device, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;

	p->enable = enable;
	p->_pad1 = 0;
	p->_pad2 = 0;

	return drbd_send_command(peer_device, P_ENABLE_REPLICATION, DATA_STREAM);
}

static void dcbp_set_code(struct p_compressed_bm *p, enum drbd_bitmap_code code)
{
	BUG_ON(code & ~0xf);
	p->encoding = (p->encoding & ~0xf) | code;
}

static void dcbp_set_start(struct p_compressed_bm *p, int set)
{
	p->encoding = (p->encoding & ~0x80) | (set ? 0x80 : 0);
}

static void dcbp_set_pad_bits(struct p_compressed_bm *p, int n)
{
	BUG_ON(n & ~0x7);
	p->encoding = (p->encoding & (~0x7 << 4)) | (n << 4);
}

/* For compat reasons, encode bitmap as if it was 4k per bit!
 * Easy: just scale the run length.
 */
static int fill_bitmap_rle_bits(struct drbd_peer_device *peer_device,
				struct p_compressed_bm *p,
				unsigned int size,
				struct bm_xfer_ctx *c)
{
	struct bitstream bs;
	unsigned long plain_bits;
	unsigned long tmp;
	unsigned long rl;
	unsigned long rl_4k;
	unsigned int len;
	unsigned int toggle;
	int bits, use_rle;

	/* may we use this feature? */
	rcu_read_lock();
	use_rle = rcu_dereference(peer_device->connection->transport.net_conf)->use_rle;
	rcu_read_unlock();
	if (!use_rle || peer_device->connection->agreed_pro_version < 90)
		return 0;

	if (c->bit_offset >= c->bm_bits)
		return 0; /* nothing to do. */

	/* use at most thus many bytes */
	bitstream_init(&bs, p->code, size, 0);
	memset(p->code, 0, size);
	/* plain bits covered in this code string */
	plain_bits = 0;

	/* p->encoding & 0x80 stores whether the first run length is set.
	 * bit offset is implicit.
	 * start with toggle == 2 to be able to tell the first iteration */
	toggle = 2;

	/* see how much plain bits we can stuff into one packet
	 * using RLE and VLI. */
	do {
		tmp = (toggle == 0) ? _drbd_bm_find_next_zero(peer_device, c->bit_offset)
				    : _drbd_bm_find_next(peer_device, c->bit_offset);
		if (tmp == -1UL) {
			tmp = c->bm_bits;
			rl = tmp - c->bit_offset;
			rl_4k = c->bm_bits_4k - (c->bit_offset << c->scale);
		} else {
			rl = tmp - c->bit_offset;
			rl_4k = rl << c->scale;
		}

		if (toggle == 2) { /* first iteration */
			if (rl == 0) {
				/* the first checked bit was set,
				 * store start value, */
				dcbp_set_start(p, 1);
				/* but skip encoding of zero run length */
				toggle = !toggle;
				continue;
			}
			dcbp_set_start(p, 0);
		}

		/* paranoia: catch zero runlength.
		 * can only happen if bitmap is modified while we scan it. */
		if (rl == 0) {
			drbd_err(peer_device, "unexpected zero runlength while encoding bitmap "
			    "t:%u bo:%lu\n", toggle, c->bit_offset);
			return -1;
		}

		bits = vli_encode_bits(&bs, rl_4k);
		if (bits == -ENOBUFS) /* buffer full */
			break;
		if (bits <= 0) {
			drbd_err(peer_device, "error while encoding bitmap: %d\n", bits);
			return 0;
		}

		toggle = !toggle;
		plain_bits += rl;
		c->bit_offset = tmp;
	} while (c->bit_offset < c->bm_bits);

	len = bs.cur.b - p->code + !!bs.cur.bit;

	if (plain_bits << c->scale < (len << 3)) {
		/* incompressible with this method.
		 * we need to rewind both word and bit position. */
		c->bit_offset -= plain_bits;
		bm_xfer_ctx_bit_to_word_offset(c);
		c->bit_offset = c->word_offset * BITS_PER_LONG;
		return 0;
	}

	/* RLE + VLI was able to compress it just fine.
	 * update c->word_offset. */
	bm_xfer_ctx_bit_to_word_offset(c);

	/* store pad_bits */
	dcbp_set_pad_bits(p, (8 - bs.cur.bit) & 0x7);

	return len;
}

/* Repeat extracted bits by "peeling off" words from the end.
 * scale != 0 implies that repeat >= 2.
 * The words are little endian (see drbd_bm_get_lel()).
 * Each source word is copied before its destination words are written,
 * so word 0 can be expanded in place, too.
 * Feel free to optimize ...
 */
static void repeat_bits(unsigned long *base, unsigned long num, unsigned int scale)
{
	unsigned int repeat = 1 << scale;
	unsigned long src, dst;
	unsigned int sbit, dbit, i;
	long n;

	for (n = num - 1; n >= 0; n--) {
		src = base[n];
		for (i = 0; i < repeat; i++) {
			dst = 0;
			for (dbit = 0; dbit < BITS_PER_LONG; dbit++) {
				sbit = (i * BITS_PER_LONG + dbit) >> scale;
				if (test_bit_le(sbit, &src))
					__set_bit_le(dbit, &dst);
			}
			base[n * repeat + i] = dst;
		}
	}
}

/*
 * send_bitmap_rle_or_plain
 *
 * Return 0 when done, 1 when another iteration is needed, and a negative error
 * code upon failure.
 *
 * For compat reasons, send bitmap as if it was 4k per bit!
 * Good thing that a "scaled" bitmap will always "compress".
 */
static int
send_bitmap_rle_or_plain(struct drbd_peer_device *peer_device, struct bm_xfer_ctx *c)
{
	struct drbd_device *device = peer_device->device;
	unsigned int header_size = drbd_header_size(peer_device->connection);
	struct p_compressed_bm *pc;
	char *p;
	int len, err;

	p = alloc_send_buffer(peer_device->connection, DRBD_SOCKET_BUFFER_SIZE, DATA_STREAM);
	if (IS_ERR(p))
		return -EIO;

	pc = (struct p_compressed_bm *)(p + header_size);

	len = fill_bitmap_rle_bits(peer_device, pc,
			DRBD_SOCKET_BUFFER_SIZE - header_size - sizeof(*pc), c);
	if (len < 0) {
		cancel_send_buffer(peer_device->connection, DATA_STREAM);
		return -EIO;
	}

	if (len) {
		dcbp_set_code(pc, RLE_VLI_Bits);
		resize_prepared_command(peer_device->connection, DATA_STREAM, sizeof(*pc) + len);
		err = __send_command(peer_device->connection, device->vnr,
				     P_COMPRESSED_BITMAP, DATA_STREAM);
		c->packets[0]++;
		c->bytes[0] += header_size + sizeof(*pc) + len;

		if (c->bit_offset >= c->bm_bits)
			len = 0; /* DONE */
	} else {
		/* was not compressible.
		 * send a buffer full of plain text bits instead. */
		unsigned int data_size;
		unsigned long num_words;
		unsigned long words_left = c->bm_words - c->word_offset;
		unsigned long *pu = (unsigned long *)pc;

		/* Only send full native bitmap words (actual granularity),
		 * scaled to what they would look like at 4k granularity.
		 * At maximum scale, which is (20 - 12), factor 256,
		 * to transfer at least one word of unscaled bitmap,
		 * we need data_size >= 256 (unsigned long) words,
		 * that is >= 2048 byte. Which we always have.
		 */
		data_size = DRBD_SOCKET_BUFFER_SIZE - header_size;
		data_size = ALIGN_DOWN(data_size, sizeof(*pu) * (1UL << c->scale));
		num_words = (data_size / sizeof(*pu)) >> c->scale;
		num_words = min_t(size_t, num_words, words_left);

		len = num_words * sizeof(*pu);
		if (len) {
			drbd_bm_get_lel(peer_device, c->word_offset, num_words, pu);

			if (c->scale) {
				repeat_bits(pu, num_words, c->scale);
				len <<= c->scale;
			}
		} else if (words_left != 0) {
			drbd_err(peer_device,
				"failed to scale %lu words by %u while sending bitmap\n",
				words_left, c->scale);
			cancel_send_buffer(peer_device->connection, DATA_STREAM);
			return -ERANGE;
		}

		resize_prepared_command(peer_device->connection, DATA_STREAM, len);
		err = __send_command(peer_device->connection, device->vnr, P_BITMAP, DATA_STREAM);

		c->word_offset += num_words;
		c->bit_offset = c->word_offset * BITS_PER_LONG;

		c->packets[1]++;
		c->bytes[1] += header_size + len;

		if (c->bit_offset > c->bm_bits)
			c->bit_offset = c->bm_bits;
	}
	if (!err) {
		if (len == 0) {
			INFO_bm_xfer_stats(peer_device, "send", c);
			return 0;
		} else
			return 1;
	}
	return -EIO;
}

/* See the comment at receive_bitmap() */
static bool _drbd_send_bitmap(struct drbd_device *device,
			     struct drbd_peer_device *peer_device)
{
	struct bm_xfer_ctx c;
	int res;

	if (get_ldev(device)) {
		if (drbd_md_test_peer_flag(peer_device, __MDF_PEER_FULL_SYNC)) {
			drbd_info(device, "Writing the whole bitmap, MDF_FullSync was set.\n");
			drbd_bm_set_many_bits(peer_device, 0, -1UL);
			if (drbd_bm_write(device, NULL)) {
				/* write_bm did fail! Leave full sync flag set in Meta P_DATA
				 * but otherwise process as per normal - need to tell other
				 * side that a full resync is required! */
				drbd_err(device, "Failed to write bitmap to disk!\n");
			} else {
				drbd_md_clear_peer_flag(peer_device, __MDF_PEER_FULL_SYNC);
				drbd_md_sync(device);
			}
		}
		c = (struct bm_xfer_ctx) {
			.bm_bits_4k = drbd_bm_bits_4k(device),
			.bm_bits = drbd_bm_bits(device),
			.bm_words = drbd_bm_words(device),
			.scale = device->bitmap->bm_block_shift - BM_BLOCK_SHIFT_4k,
		};

		put_ldev(device);
	} else {
		return false;
	}

	do {
		if (get_ldev(device)) {
			res = send_bitmap_rle_or_plain(peer_device, &c);
			put_ldev(device);
		} else {
			return false;
		}
	} while (res > 0);

	return res == 0;
}

int drbd_send_bitmap(struct drbd_device *device, struct drbd_peer_device *peer_device)
{
	struct drbd_transport *peer_transport = &peer_device->connection->transport;
	int err = -1;

	if (peer_device->bitmap_index == -1) {
		drbd_err(peer_device, "No bitmap allocated in drbd_send_bitmap()!\n");
		return -EIO;
	}

	mutex_lock(&peer_device->connection->mutex[DATA_STREAM]);
	if (peer_transport->class->ops.stream_ok(peer_transport, DATA_STREAM))
		err = !_drbd_send_bitmap(device, peer_device);
	mutex_unlock(&peer_device->connection->mutex[DATA_STREAM]);

	return err;
}

int drbd_send_rs_deallocated(struct drbd_peer_device *peer_device,
			     struct drbd_peer_request *peer_req)
{
	struct p_block_ack *p_id;

	if (peer_device->connection->agreed_pro_version < 122) {
		struct p_block_desc *p;

		p = drbd_prepare_command(peer_device, sizeof(*p), DATA_STREAM);
		if (!p)
			return -EIO;
		p->sector = cpu_to_be64(peer_req->i.sector);
		p->blksize = cpu_to_be32(peer_req->i.size);
		p->pad = 0;
		return drbd_send_command(peer_device, P_RS_DEALLOCATED, DATA_STREAM);
	}

	p_id = drbd_prepare_command(peer_device, sizeof(*p_id), DATA_STREAM);
	if (!p_id)
		return -EIO;
	p_id->sector = cpu_to_be64(peer_req->i.sector);
	p_id->blksize = cpu_to_be32(peer_req->i.size);
	p_id->block_id = peer_req->block_id;
	p_id->seq_num = 0;
	return drbd_send_command(peer_device, P_RS_DEALLOCATED_ID, DATA_STREAM);
}

int drbd_send_drequest(struct drbd_peer_device *peer_device,
		       sector_t sector, int size, u64 block_id)
{
	struct p_block_req *p;

	p = drbd_prepare_command(peer_device, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;
	p->sector = cpu_to_be64(sector);
	p->block_id = block_id;
	p->blksize = cpu_to_be32(size);
	p->pad = 0;
	return drbd_send_command(peer_device, P_DATA_REQUEST, DATA_STREAM);
}

static void *drbd_prepare_rs_req(struct drbd_peer_device *peer_device, enum drbd_packet cmd, int payload_size,
		sector_t sector, int blksize, u64 block_id, unsigned int dagtag_node_id, u64 dagtag)
{
	void *payload;
	struct p_block_req_common *req_common;

	if (cmd == P_RS_DAGTAG_REQ || cmd == P_RS_CSUM_DAGTAG_REQ || cmd == P_RS_THIN_DAGTAG_REQ ||
			cmd == P_OV_DAGTAG_REQ || cmd == P_OV_DAGTAG_REPLY ||
			cmd == P_RS_DAGTAG_WAIT_REQ) {
		struct p_rs_req *p;
		/* Due to the slightly complicated nested struct definition,
		 * verify that the packet size is as expected. */
		BUILD_BUG_ON(sizeof(struct p_rs_req) != 32);
		p = drbd_prepare_command(peer_device, sizeof(*p) + payload_size, DATA_STREAM);
		if (!p)
			return NULL;
		payload = p + 1;
		req_common = &p->req_common;
		p->dagtag_node_id = cpu_to_be32(dagtag_node_id);
		p->dagtag = cpu_to_be64(dagtag);
	} else {
		struct p_block_req *p;
		/* Due to the slightly complicated nested struct definition,
		 * verify that the packet size is as expected. */
		BUILD_BUG_ON(sizeof(struct p_block_req) != 24);
		p = drbd_prepare_command(peer_device, sizeof(*p) + payload_size, DATA_STREAM);
		if (!p)
			return NULL;
		payload = p + 1;
		req_common = &p->req_common;
		p->pad = 0;
	}

	req_common->sector = cpu_to_be64(sector);
	req_common->block_id = block_id;
	req_common->blksize = cpu_to_be32(blksize);

	return payload;
}

int drbd_send_rs_request(struct drbd_peer_device *peer_device, enum drbd_packet cmd,
		       sector_t sector, int size, u64 block_id,
		       unsigned int dagtag_node_id, u64 dagtag)
{
	if (!drbd_prepare_rs_req(peer_device, cmd, 0,
				sector, size, block_id, dagtag_node_id, dagtag))
		return -EIO;
	return drbd_send_command(peer_device, cmd, DATA_STREAM);
}

void *drbd_prepare_drequest_csum(struct drbd_peer_request *peer_req, enum drbd_packet cmd,
		int digest_size, unsigned int dagtag_node_id, u64 dagtag)
{
	struct drbd_peer_device *peer_device = peer_req->peer_device;

	return drbd_prepare_rs_req(peer_device, cmd, digest_size,
			peer_req->i.sector, peer_req->i.size, peer_req->block_id,
			dagtag_node_id, dagtag);
}


static int __send_bio(struct drbd_peer_device *peer_device, struct bio *bio, unsigned int msg_flags)
{
	struct drbd_connection *connection = peer_device->connection;
	struct drbd_transport *transport = &connection->transport;
	struct drbd_transport_ops *tr_ops = &transport->class->ops;
	int err;

	err = flush_send_buffer(connection, DATA_STREAM);
	if (!err) {
		err = tr_ops->send_bio(transport, bio, msg_flags);
		if (err)
			connection->send_buffer[DATA_STREAM].dead = true;
		else
			peer_device->send_cnt += bio->bi_iter.bi_size >> 9;
	}

	return err;
}

/* sendmsg(MSG_SPLICE_PAGES) (former (sendpage()) increases the page ref_count
 * and hands it to the network stack. After the NIC DMA sends the data, it
 * decreases that page's ref_count.
 * We may not do this for protocol A, where we could complete a write operation
 * before the network stack sends the data.
 */
static int
drbd_send_bio(struct drbd_peer_device *peer_device, struct bio *bio, unsigned int msg_flags)
{
	if (drbd_disable_sendpage)
		msg_flags &= ~MSG_SPLICE_PAGES;

	/* e.g. XFS meta- & log-data is in slab pages have !sendpage_ok(page) */
	if (msg_flags & MSG_SPLICE_PAGES) {
		struct bvec_iter iter;
		struct bio_vec bvec;

		bio_for_each_segment(bvec, bio, iter) {
			struct page *page = bvec.bv_page;

			if (!sendpage_ok(page)) {
				msg_flags &= ~MSG_SPLICE_PAGES;
				break;
			}
		}
	}

	return __send_bio(peer_device, bio, msg_flags);
}

static int drbd_send_ee(struct drbd_peer_device *peer_device, struct drbd_peer_request *peer_req)
{
	struct bio *bio;
	int err = 0;

	bio_list_for_each(bio, &peer_req->bios) {
		err = __send_bio(peer_device, bio,
				 peer_req->flags & EE_RELEASE_TO_MEMPOOL ? 0 : MSG_SPLICE_PAGES);
		if (err)
			break;
	}

	return err;
}

/* see also wire_flags_to_bio() */
static u32 bio_flags_to_wire(struct drbd_connection *connection, struct bio *bio)
{
	if (connection->agreed_pro_version >= 95)
		return  (bio->bi_opf & REQ_SYNC ? DP_RW_SYNC : 0) |
			(bio->bi_opf & REQ_FUA ? DP_FUA : 0) |
			(bio->bi_opf & REQ_PREFLUSH ? DP_FLUSH : 0) |
			(bio_op(bio) == REQ_OP_DISCARD ? DP_DISCARD : 0) |
			(bio_op(bio) == REQ_OP_WRITE_ZEROES ?
			 ((connection->agreed_features & DRBD_FF_WZEROES) ?
			  (DP_ZEROES | (!(bio->bi_opf & REQ_NOUNMAP) ? DP_DISCARD : 0))
			  : DP_DISCARD)
			 : 0);

	/* else: we used to communicate one bit only in older DRBD */
	return bio->bi_opf & REQ_SYNC ? DP_RW_SYNC : 0;
}

/* Used to send write or TRIM aka REQ_OP_DISCARD requests
 * R_PRIMARY -> Peer	(P_DATA, P_TRIM)
 */
int drbd_send_dblock(struct drbd_peer_device *peer_device, struct drbd_request *req)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_connection *connection = peer_device->connection;
	char *const before = connection->scratch_buffer.d.before;
	char *const after = connection->scratch_buffer.d.after;
	struct p_trim *trim = NULL;
	struct p_data *p;
	void *digest_out = NULL;
	unsigned int dp_flags = 0;
	int digest_size = 0;
	int err;
	const unsigned int s = req->net_rq_state[peer_device->node_id];
	const enum req_op op = bio_op(req->master_bio);

	if (op == REQ_OP_DISCARD || op == REQ_OP_WRITE_ZEROES) {
		trim = drbd_prepare_command(peer_device, sizeof(*trim), DATA_STREAM);
		if (!trim)
			return -EIO;
		p = &trim->p_data;
		trim->size = cpu_to_be32(req->i.size);
	} else {
		if (connection->integrity_tfm)
			digest_size = crypto_shash_digestsize(connection->integrity_tfm);

		p = drbd_prepare_command(peer_device, sizeof(*p) + digest_size, DATA_STREAM);
		if (!p)
			return -EIO;
		digest_out = p + 1;
	}

	p->sector = cpu_to_be64(req->i.sector);
	p->block_id = (unsigned long)req;
	p->seq_num = cpu_to_be32(atomic_inc_return(&peer_device->packet_seq));
	dp_flags = bio_flags_to_wire(connection, req->master_bio);
	if (peer_device->repl_state[NOW] >= L_SYNC_SOURCE && peer_device->repl_state[NOW] <= L_PAUSED_SYNC_T)
		dp_flags |= DP_MAY_SET_IN_SYNC;
	if (connection->agreed_pro_version >= 100) {
		if (s & RQ_EXP_RECEIVE_ACK)
			dp_flags |= DP_SEND_RECEIVE_ACK;
		if (s & RQ_EXP_WRITE_ACK || dp_flags & DP_MAY_SET_IN_SYNC)
			dp_flags |= DP_SEND_WRITE_ACK;
	}
	p->dp_flags = cpu_to_be32(dp_flags);

	if (trim) {
		err = __send_command(connection, device->vnr,
				(dp_flags & DP_ZEROES) ? P_ZEROES : P_TRIM, DATA_STREAM);
		goto out;
	}

	if (digest_size && digest_out) {
		WARN_ON(digest_size > sizeof(connection->scratch_buffer.d.before));
		drbd_csum_bio(connection->integrity_tfm, req->master_bio, before);
		memcpy(digest_out, before, digest_size);
	}

	additional_size_command(connection, DATA_STREAM, req->i.size);
	err = __send_command(connection, device->vnr, P_DATA, DATA_STREAM);
	if (!err) {
		/* For protocol A, we have to memcpy the payload into
		 * socket buffers, as we may complete right away
		 * as soon as we handed it over to tcp, at which point the data
		 * pages may become invalid.
		 *
		 * For data-integrity enabled, we copy it as well, so we can be
		 * sure that even if the bio pages may still be modified, it
		 * won't change the data on the wire, thus if the digest checks
		 * out ok after sending on this side, but does not fit on the
		 * receiving side, we sure have detected corruption elsewhere.
		 */
		bool proto_b_or_c = (s & (RQ_EXP_RECEIVE_ACK | RQ_EXP_WRITE_ACK));
		int msg_flags =  proto_b_or_c && !digest_size ? MSG_SPLICE_PAGES : 0;

		err = drbd_send_bio(peer_device, req->master_bio, msg_flags);

		/* double check digest, sometimes buffers have been modified in flight. */
		if (digest_size > 0) {
			drbd_csum_bio(connection->integrity_tfm, req->master_bio, after);
			if (memcmp(before, after, digest_size)) {
				drbd_warn(device,
					"Digest mismatch, buffer modified by upper layers during write: %llus +%u\n",
					(unsigned long long)req->i.sector, req->i.size);
			}
		}
	}
out:
	mutex_unlock(&connection->mutex[DATA_STREAM]);

	return err;
}

/* answer packet, used to send data back for read requests:
 *  Peer       -> (diskless) R_PRIMARY   (P_DATA_REPLY)
 *  L_SYNC_SOURCE -> L_SYNC_TARGET         (P_RS_DATA_REPLY)
 */
int drbd_send_block(struct drbd_peer_device *peer_device, enum drbd_packet cmd,
		    struct drbd_peer_request *peer_req)
{
	struct drbd_connection *connection = peer_device->connection;
	struct p_data *p;
	int err;
	int digest_size;

	digest_size = connection->integrity_tfm ?
		      crypto_shash_digestsize(connection->integrity_tfm) : 0;

	p = drbd_prepare_command(peer_device, sizeof(*p) + digest_size, DATA_STREAM);

	if (!p)
		return -EIO;
	p->sector = cpu_to_be64(peer_req->i.sector);
	p->block_id = peer_req->block_id;
	p->seq_num = 0;  /* unused */
	p->dp_flags = 0;

	/* Older peers expect block_id for P_RS_DATA_REPLY to be ID_SYNCER. */
	if (connection->agreed_pro_version < 122 && cmd == P_RS_DATA_REPLY)
		p->block_id = ID_SYNCER;

	if (digest_size)
		drbd_csum_bios(connection->integrity_tfm, &peer_req->bios, p + 1);
	additional_size_command(connection, DATA_STREAM, peer_req->i.size);
	err = __send_command(connection,
			     peer_device->device->vnr, cmd, DATA_STREAM);
	if (!err)
		err = drbd_send_ee(peer_device, peer_req);
	mutex_unlock(&connection->mutex[DATA_STREAM]);

	return err;
}

int drbd_send_out_of_sync(struct drbd_peer_device *peer_device, sector_t sector, unsigned int size)
{
	struct p_block_desc *p;

	p = drbd_prepare_command(peer_device, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;
	p->sector = cpu_to_be64(sector);
	p->blksize = cpu_to_be32(size);
	p->pad = 0;
	return drbd_send_command(peer_device, P_OUT_OF_SYNC, DATA_STREAM);
}

int drbd_send_dagtag(struct drbd_connection *connection, u64 dagtag)
{
	struct p_dagtag *p;

	if (connection->agreed_pro_version < 110)
		return 0;

	p = conn_prepare_command(connection, sizeof(*p), DATA_STREAM);
	if (!p)
		return -EIO;
	p->dagtag = cpu_to_be64(dagtag);
	return send_command(connection, -1, P_DAGTAG, DATA_STREAM);
}

/* primary_peer_present_and_not_two_primaries_allowed() */
static bool primary_peer_present(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	struct drbd_net_conf *nc;
	bool two_primaries, rv = false;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		nc = rcu_dereference(connection->transport.net_conf);
		two_primaries = nc ? nc->two_primaries : false;

		if (connection->peer_role[NOW] == R_PRIMARY && !two_primaries) {
			rv = true;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

static bool any_disk_is_uptodate(struct drbd_device *device)
{
	bool ret = false;

	rcu_read_lock();
	if (device->disk_state[NOW] == D_UP_TO_DATE)
		ret = true;
	else {
		struct drbd_peer_device *peer_device;

		for_each_peer_device_rcu(peer_device, device) {
			if (peer_device->disk_state[NOW] == D_UP_TO_DATE) {
				ret = true;
				break;
			}
		}
	}
	rcu_read_unlock();

	return ret;
}

/* If we are trying to (re-)establish some connection,
 * it may be useful to re-try the conditions in drbd_open().
 * But if we have no connection at all (yet/anymore),
 * or are disconnected and not trying to (re-)establish,
 * or are established already, retrying won't help at all.
 * Asking the same peer(s) the same question
 * is unlikely to change their answer.
 * Almost always triggered by udev (and the configured probes) while bringing
 * the resource "up", just after "new-minor", even before "attach" or any
 * "peers"/"paths" are configured.
 */
static bool connection_state_may_improve_soon(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	bool ret = false;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		enum drbd_conn_state cstate = connection->cstate[NOW];

		if (C_DISCONNECTING < cstate && cstate < C_CONNECTED) {
			ret = true;
			break;
		}
	}
	rcu_read_unlock();
	return ret;
}

/* TASK_COMM_LEN reserves one '\0', sizeof("") both include '\0',
 * that's room enough for ':' and ' ' separators and the EOS.
 */
union comm_pid_tag_buf {
	char comm[TASK_COMM_LEN];
	char buf[TASK_COMM_LEN + sizeof("2147483647") + sizeof("auto-promote")];
};

static void snprintf_current_comm_pid_tag(union comm_pid_tag_buf *s, const char *tag)
{
	int len;

	get_task_comm(s->comm, current);
	len = strlen(s->buf);
	snprintf(s->buf + len, sizeof(s->buf)-len, ":%d %s", task_pid_nr(current), tag);
}

static int try_to_promote(struct drbd_device *device, long timeout, bool ndelay)
{
	struct drbd_resource *resource = device->resource;
	int rv;

	do {
		union comm_pid_tag_buf tag;
		unsigned long start = jiffies;
		long t;

		snprintf_current_comm_pid_tag(&tag, "auto-promote");
		rv = drbd_set_role(resource, R_PRIMARY, 0, tag.buf, NULL);
		timeout -= jiffies - start;

		if (ndelay || rv >= SS_SUCCESS || timeout <= 0) {
			break;
		} else if (rv == SS_CW_FAILED_BY_PEER) {
			/* Probably udev has it open read-only on one of the peers;
			   since commit cbcbb50a65 from 2017 it waits on the peer;
			   retry only if the timeout permits */
			if (jiffies - start < HZ / 10) {
				t = schedule_timeout_interruptible(HZ / 10);
				if (t)
					break;
				timeout -= HZ / 10;
			}
		} else if (rv == SS_TWO_PRIMARIES) {
			/* Wait till the peer demoted itself */
			t = wait_event_interruptible_timeout(resource->state_wait,
				resource->role[NOW] == R_PRIMARY ||
				(!primary_peer_present(resource) && any_disk_is_uptodate(device)),
				timeout);
			if (t <= 0)
				break;
			timeout = t;
		} else if (rv == SS_NO_UP_TO_DATE_DISK && connection_state_may_improve_soon(resource)) {
			/* Wait until we get a connection established */
			t = wait_event_interruptible_timeout(resource->state_wait,
				any_disk_is_uptodate(device), timeout);
			if (t <= 0)
				break;
			timeout = t;
		} else {
			break;
		}
	} while (timeout > 0);
	return rv;
}

static int ro_open_cond(struct drbd_device *device)
{
	struct drbd_resource *resource = device->resource;

	if (!device->have_quorum[NOW])
		return -ENODATA;
	else if (resource->role[NOW] != R_PRIMARY &&
		primary_peer_present(resource) && !drbd_allow_oos)
		return -EMEDIUMTYPE;
	else if (any_disk_is_uptodate(device))
		return 0;
	else if (connection_state_may_improve_soon(resource))
		return -EAGAIN;
	else
		return -ENODATA;
}

enum ioc_rv {
	IOC_SLEEP = 0,
	IOC_OK = 1,
	IOC_ABORT = 2,
};

/* If we are in the middle of a cluster wide state change, we don't want
 * to change (open_cnt == 0), as that then could cause a failure to commit
 * some already promised peer auto-promote locally.
 * So we wait until the pending remote_state_change is finalized,
 * or give up when the timeout is reached.
 *
 * But we don't want to fail an open on a Primary just because it happens
 * during some unrelated remote state change.
 * If we are already Primary, or already have an open count != 0,
 * we don't need to wait, it won't change anything.
 */
static enum ioc_rv inc_open_count(struct drbd_device *device, blk_mode_t mode)
{
	struct drbd_resource *resource = device->resource;
	enum ioc_rv r;

	if (test_bit(DOWN_IN_PROGRESS, &resource->flags))
		return IOC_ABORT;

	read_lock_irq(&resource->state_rwlock);
	if (test_bit(UNREGISTERED, &device->flags))
		r = IOC_ABORT;
	else if (resource->remote_state_change &&
		resource->role[NOW] != R_PRIMARY &&
		(device->open_cnt == 0 || mode & BLK_OPEN_WRITE)) {
		if (mode & BLK_OPEN_NDELAY)
			r = IOC_ABORT;
		else
			r = IOC_SLEEP;
	} else {
		r = IOC_OK;
		device->open_cnt++;
		if (mode & BLK_OPEN_WRITE)
			device->writable = true;
	}
	read_unlock_irq(&resource->state_rwlock);

	return r;
}

static void __prune_or_free_openers(struct drbd_device *device, pid_t pid)
{
	struct opener *pos, *tmp;

	list_for_each_entry_safe(pos, tmp, &device->openers, list) {
		// if pid == 0, i.e., counts were 0, delete all entries, else the matching one
		if (pid == 0 || pid == pos->pid) {
			dynamic_drbd_dbg(device, "%sopeners del: %s(%d)\n", pid == 0 ? "" : "all ",
					pos->comm, pos->pid);
			list_del(&pos->list);
			kfree(pos);

			/* in case we remove a real process, stop here, there might be multiple openers with the same pid */
			/* this assumes that the oldest opener with the same pid releases first. "as good as it gets" */
			if (pid != 0)
				break;
		}
	}
}

static void free_openers(struct drbd_device *device)
{
	__prune_or_free_openers(device, 0);
}

static void prune_or_free_openers(struct drbd_device *device, pid_t pid)
{
	spin_lock(&device->openers_lock);
	__prune_or_free_openers(device, pid);
	spin_unlock(&device->openers_lock);
}

static void add_opener(struct drbd_device *device, bool did_auto_promote)
{
	struct opener *opener, *tmp;
	ktime_t now = ktime_get_real();
	int len = 0;

	if (did_auto_promote) {
		struct drbd_resource *resource = device->resource;

		resource->auto_promoted_by.minor = device->minor;
		resource->auto_promoted_by.pid = task_pid_nr(current);
		resource->auto_promoted_by.opened = now;
		get_task_comm(resource->auto_promoted_by.comm, current);
	}
	opener = kmalloc_obj(*opener, GFP_NOIO);
	if (!opener)
		return;
	get_task_comm(opener->comm, current);
	opener->pid = task_pid_nr(current);
	opener->opened = now;

	spin_lock(&device->openers_lock);
	list_for_each_entry(tmp, &device->openers, list)
		if (++len > 100) { /* 100 ought to be enough for everybody */
			dynamic_drbd_dbg(device, "openers: list full, do not add new opener\n");
			kfree(opener);
			goto out;
		}

	list_add(&opener->list, &device->openers);
	dynamic_drbd_dbg(device, "openers add: %s(%d)\n", opener->comm, opener->pid);
out:
	spin_unlock(&device->openers_lock);
}

static int drbd_open(struct gendisk *gd, blk_mode_t mode)
{
	struct drbd_device *device = gd->private_data;
	struct drbd_resource *resource = device->resource;
	long timeout = resource->res_opts.auto_promote_timeout * HZ / 10;
	enum drbd_state_rv rv = SS_UNKNOWN_ERROR;
	bool was_writable;
	enum ioc_rv r;
	int err = 0;

	/* Fail read-only open from systemd-udev (version <= 238) */
	if (!(mode & BLK_OPEN_WRITE) && !drbd_allow_oos) {
		char comm[TASK_COMM_LEN];

		get_task_comm(comm, current);
		if (!strcmp("systemd-udevd", comm))
			return -EACCES;
	}

	/* Fail read-write open early,
	 * in case someone explicitly set us read-only (blockdev --setro) */
	if (bdev_read_only(gd->part0) && (mode & BLK_OPEN_WRITE))
		return -EACCES;

	if (resource->fail_io[NOW])
		return -ENOTRECOVERABLE;

	kref_get(&device->kref);
	kref_debug_get(&device->kref_debug, 3);

	mutex_lock(&resource->open_release);
	was_writable = device->writable;

	timeout = wait_event_interruptible_timeout(resource->twopc_wait,
						   (r = inc_open_count(device, mode)),
						   timeout);

	if (r == IOC_ABORT || (r == IOC_SLEEP && timeout <= 0)) {
		mutex_unlock(&resource->open_release);

		kref_debug_put(&device->kref_debug, 3);
		kref_put(&device->kref, drbd_destroy_device);
		return -EAGAIN;
	}

	if (resource->res_opts.auto_promote) {
		/* Allow opening in read-only mode on an unconnected secondary.
		   This avoids split brain when the drbd volume gets opened
		   temporarily by udev while it scans for PV signatures. */

		if (mode & BLK_OPEN_WRITE) {
			if (resource->role[NOW] == R_SECONDARY) {
				rv = try_to_promote(device, timeout, (mode & BLK_OPEN_NDELAY));
				if (rv < SS_SUCCESS)
					drbd_info(resource, "Auto-promote failed: %s (%d)\n",
						  drbd_set_st_err_str(rv), rv);
			}
		} else if ((mode & BLK_OPEN_NDELAY) == 0) {
			/* Double check peers
			 *
			 * Some services may try to first open ro, and only if that
			 * works open rw.  An attempt to failover immediately after
			 * primary crash, before DRBD has noticed that the primary peer
			 * is gone, would result in open failure, thus failure to take
			 * over services. */
			err = ro_open_cond(device);
			if (err == -EMEDIUMTYPE) {
				drbd_check_peers(resource);
				err = -EAGAIN;
			}
			if (err == -EAGAIN) {
				wait_event_interruptible_timeout(resource->state_wait,
					ro_open_cond(device) != -EAGAIN,
					resource->res_opts.auto_promote_timeout * HZ / 10);
			}
		}
	} else if (resource->role[NOW] != R_PRIMARY &&
			!(mode & BLK_OPEN_WRITE) && !drbd_allow_oos) {
		err = -EMEDIUMTYPE;
		goto out;
	}

	if (test_bit(UNREGISTERED, &device->flags)) {
		err = -ENODEV;
	} else if (mode & BLK_OPEN_WRITE) {
		if (resource->role[NOW] != R_PRIMARY)
			err = rv == SS_INTERRUPTED ? -ERESTARTSYS : -EROFS;
	} else /* READ access only */ {
		err = ro_open_cond(device);
	}
out:
	/* still keep mutex, but release ASAP */
	if (!err) {
		add_opener(device, rv >= SS_SUCCESS);
		/* Only interested in first open and last close. */
		if (device->open_cnt == 1) {
			struct drbd_device_info info;

			device_to_info(&info, device);
			mutex_lock(&notification_mutex);
			notify_device_state(NULL, 0, device, &info, NOTIFY_CHANGE);
			mutex_unlock(&notification_mutex);
		}
	} else
		device->writable = was_writable;

	mutex_unlock(&resource->open_release);
	if (err) {
		drbd_release(gd);
		if (err == -EAGAIN && !(mode & BLK_OPEN_NDELAY))
			err = -EMEDIUMTYPE;
	}

	return err;
}

void drbd_open_counts(struct drbd_resource *resource, int *rw_count_ptr, int *ro_count_ptr)
{
	struct drbd_device *device;
	int vnr, rw_count = 0, ro_count = 0;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		if (device->writable)
			rw_count += device->open_cnt;
		else
			ro_count += device->open_cnt;
	}
	rcu_read_unlock();
	*rw_count_ptr = rw_count;
	*ro_count_ptr = ro_count;
}

static void wait_for_peer_disk_updates(struct drbd_resource *resource)
{
	struct drbd_peer_device *peer_device;
	struct drbd_device *device;
	int vnr;

restart:
	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		for_each_peer_device_rcu(peer_device, device) {
			if (test_bit(GOT_NEG_ACK, peer_device->flags)) {
				clear_bit(GOT_NEG_ACK, peer_device->flags);
				rcu_read_unlock();
				wait_event(resource->state_wait, peer_device->disk_state[NOW] < D_UP_TO_DATE);
				goto restart;
			}
		}
	}
	rcu_read_unlock();
}

/* Barrier numbers are epoch numbers, with gaps. Once the sender is past @epoch,
 * the barriers of earlier epochs are acked if all are, or if one >= @epoch - 1 is.
 */
static bool barriers_acked(struct drbd_resource *resource, unsigned int epoch, u64 *done)
{
	struct drbd_connection *connection;
	bool acked = true;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		u64 mask = NODE_MASK(connection->peer_node_id);
		bool seen;
		int epoch_nr, sent, ack;

		if (*done & mask)
			continue;
		/* without the connection, the peer gets the writes by resync */
		if (connection->cstate[NOW] != C_CONNECTED) {
			*done |= mask;
			continue;
		}
		/* pairs with smp_store_release() in re_init_if_first_write() */
		seen = smp_load_acquire(&connection->send.seen_any_write_yet);
		/* pairs with smp_store_release() in maybe_send_barrier() */
		epoch_nr = smp_load_acquire(&connection->send.current_epoch_nr);
		if (seen && (int)(epoch_nr - epoch) < 0) {
			acked = false;
			break;
		}
		sent = READ_ONCE(connection->send.last_sent_epoch_nr);
		ack = READ_ONCE(connection->last_acked_epoch_nr);
		if (ack != sent && (int)(ack - (epoch - 1)) < 0) {
			acked = false;
			break;
		}
		*done |= mask;
	}
	rcu_read_unlock();

	return acked;
}

/* Close the epoch, wait for each connected peer's barrier acks of the writes
 * in earlier epochs. A later write delays it by at most one barrier ack.
 */
static void wait_for_barrier_acks(struct drbd_resource *resource)
{
	unsigned int epoch;
	u64 done = 0;

	start_new_tl_epoch(resource);
	epoch = atomic_read(&resource->current_tle_nr);
	wait_event(resource->barrier_wait, barriers_acked(resource, epoch, &done));
}

/* Like wait_for_barrier_acks(); returns -ERESTARTSYS when interrupted */
int wait_for_barrier_acks_interruptible(struct drbd_resource *resource)
{
	unsigned int epoch;
	u64 done = 0;

	start_new_tl_epoch(resource);
	epoch = atomic_read(&resource->current_tle_nr);
	return wait_event_interruptible(resource->barrier_wait,
					barriers_acked(resource, epoch, &done));
}

static void drbd_fsync_device(struct drbd_device *device)
{
	struct drbd_resource *resource = device->resource;

	sync_blockdev(device->vdisk->part0);
	/* Prevent writes occurring after demotion, at least
	 * the writes already submitted in this context. This
	 * covers the case where DRBD auto-demotes on release,
	 * which is important because it often occurs
	 * immediately after a write. */
	wait_event(device->misc_wait, !atomic_read(&device->ap_bio_cnt[WRITE]));

	wait_for_barrier_acks(resource);
	/* After waiting for pending barriers, we got any possible NEG_ACKs,
	   and see them in wait_for_peer_disk_updates() */
	wait_for_peer_disk_updates(resource);

	/* In case switching from R_PRIMARY to R_SECONDARY works
	   out, there is no rw opener at this point. Thus, no new
	   writes can come in. -> Flushing queued peer acks is
	   necessary and sufficient.
	   The cluster wide role change required packets to be
	   received by the sender. -> We can be sure that the
	   peer_acks queued on a sender's TODO list go out before
	   we send the two phase commit packet.
	*/
	drbd_flush_peer_acks(resource);
}

static void drbd_release(struct gendisk *gd)
{
	struct drbd_device *device = gd->private_data;
	struct drbd_resource *resource = device->resource;
	int open_rw_cnt, open_ro_cnt;

	mutex_lock(&resource->open_release);
	/* The last one to close already called sync_blockdevice(), generic
	 * bdev_release() respectively blkdev_put_whole() takes care of that.
	 * We still want our side effects of drbd_fsync_device():
	 * wait until all peers confirmed they have all the data, regardless of
	 * replication protocol, even if that is asynchronous.
	 * Still, do it before decreasing the open_cnt, just in case, so we
	 * won't confuse drbd_reject_write_early() or other code paths that may
	 * check for open_cnt != 0 when they see write requests.
	 */
	if (device->writable && device->open_cnt == 1) {
		drbd_fsync_device(device);
		device->writable = false;
	}
	device->open_cnt--;
	drbd_open_counts(resource, &open_rw_cnt, &open_ro_cnt);

	if (open_ro_cnt == 0)
		wake_up_all(&resource->state_wait);

	if (test_bit(UNREGISTERED, &device->flags) && device->open_cnt == 0 &&
	    !test_and_set_bit(DESTROYING_DEV, &device->flags))
		call_rcu(&device->rcu, drbd_reclaim_device);

	if (resource->res_opts.auto_promote &&
			open_rw_cnt == 0 &&
			resource->role[NOW] == R_PRIMARY &&
			!test_bit(EXPLICIT_PRIMARY, &resource->flags)) {
		union comm_pid_tag_buf tag;
		int rv;

		snprintf_current_comm_pid_tag(&tag, "auto-demote");

		/*
		 * Auto-demote is triggered by the last opener releasing the
		 * DRBD device. However, it is an implicit action, so it should
		 * not be affected by the state of the process. In particular,
		 * it should ignore any pending signals. It may be the case
		 * that the process is releasing DRBD because it is being
		 * terminated using a signal. Masking signals is not enough:
		 * a group exit's SIGKILL and TIF_NOTIFY_SIGNAL are pending
		 * through any mask, so the waits themselves ignore signals.
		 */
		rv = drbd_set_role(resource, R_SECONDARY, CS_NO_SIGNALS, tag.buf, NULL);
		/* The peers answer; try again once their change is done. */
		if (rv == SS_CONCURRENT_ST_CHG)
			rv = drbd_set_role(resource, R_SECONDARY, CS_NO_SIGNALS, tag.buf, NULL);
		/*
		 * Nor should it stay Primary because a peer does not answer.
		 * Demote locally, as before demotion became a two-phase commit;
		 * the peers learn the new role from a P_STATE.
		 */
		if (rv == SS_TIMEOUT) {
			drbd_warn(resource, "Cluster-wide demotion failed: %s, demoting locally\n",
				  drbd_set_st_err_str(rv));
			rv = drbd_set_role(resource, R_SECONDARY,
					   CS_NO_SIGNALS | CS_LOCAL_ONLY | CS_VERBOSE,
					   tag.buf, NULL);
		}
		if (rv < SS_SUCCESS)
			drbd_warn(resource, "Auto-demote failed: %s (%d)\n",
					drbd_set_st_err_str(rv), rv);
	}

	if (open_ro_cnt == 0 && open_rw_cnt == 0 && resource->fail_io[NOW]) {
		unsigned long irq_flags;

		begin_state_change(resource, &irq_flags, CS_VERBOSE);
		resource->fail_io[NEW] = false;
		end_state_change(resource, &irq_flags, "release");
	}

	/* if the open count is 0, we free the whole list, otherwise we remove the specific pid */
	prune_or_free_openers(device, (device->open_cnt == 0) ? 0 : task_pid_nr(current));
	if (open_rw_cnt == 0 && open_ro_cnt == 0 && resource->auto_promoted_by.pid != 0)
		memset(&resource->auto_promoted_by, 0, sizeof(resource->auto_promoted_by));
	if (device->open_cnt == 0) {
		struct drbd_device_info info;

		device_to_info(&info, device);
		mutex_lock(&notification_mutex);
		notify_device_state(NULL, 0, device, &info, NOTIFY_CHANGE);
		mutex_unlock(&notification_mutex);
	}
	mutex_unlock(&resource->open_release);

	kref_debug_put(&device->kref_debug, 3);
	kref_put(&device->kref, drbd_destroy_device);  /* might destroy the resource as well */
}

static void drbd_remove_all_paths(struct drbd_connection *connection)
{
	struct drbd_resource *resource = connection->resource;
	struct drbd_transport *transport = &connection->transport;
	struct drbd_path *path, *tmp;

	lockdep_assert_held(&resource->conf_update);

	list_for_each_entry(path, &transport->paths, list)
		set_bit(TR_UNREGISTERED, &path->flags);

	/* Ensure flag visible before list manipulation. */
	smp_wmb();

	list_for_each_entry_safe(path, tmp, &transport->paths, list) {
		/* Exclusive with reading state, in particular remember_state_change() */
		write_lock_irq(&resource->state_rwlock);
		list_del_rcu(&path->list);
		write_unlock_irq(&resource->state_rwlock);

		transport->class->ops.remove_path(path);
		notify_path(connection, path, NOTIFY_DESTROY);
		call_rcu(&path->rcu, drbd_reclaim_path);
	}
}

/** __drbd_net_exit is called when a network namespace is removed.
 *
 * For DRBD this means it needs to remove any sockets assigned to that namespace,
 * i.e. it needs to disconnect some connections. It also needs to remove those
 * paths associated with the to be removed namespace, so the connection can be
 * reconfigured from a new namespace.
 */
static void __net_exit __drbd_net_exit(struct net *net)
{
	struct drbd_resource *resource;
	struct drbd_connection *connection, *n;
	enum drbd_state_rv rv;
	LIST_HEAD(connections_wait_list);

	/* Disconnect and removal of paths works in 3 steps:
	 * 1. Find all connections associated with the namespace, add it to a separate list.
	 * 2. Iterate over all connections in the new list and start the disconnect.
	 * 3. Iterate again over all connections, waiting for them to disconnect and remove the path configuration.*/

	/* Step 1 */
	rcu_read_lock();
	for_each_resource_rcu(resource, &drbd_resources) {
		for_each_connection_rcu(connection, resource) {
			/* We don't have to worry about any races here:
			 * For a connection to be "missed", it would need to be configured
			 * from the namespace to be removed. Since netlink does keep the
			 * namespace alive for the duration of it's connection, we can
			 * assume the namespace assignment can no longer be changed. */
			if (net_eq(net, drbd_net_assigned_to_connection(connection))) {
				drbd_info(connection, "Disconnect because network namespace is exiting\n");

				kref_debug_get(&connection->kref_debug, 16);
				kref_get(&connection->kref);

				list_add(&connection->remove_net_list, &connections_wait_list);
			}
		}
	}
	rcu_read_unlock();

	/* Step 2 */
	list_for_each_entry(connection, &connections_wait_list, remove_net_list) {
		/* We just start the disconnect here.  We have to use force=true here,
		 * otherwise the disconnect might fail waiting for some openers to disappear.
		 *
		 * Actually waiting for the disconnect is relegated to step 3, so we disconnect
		 * in parallel. */
		rv = change_cstate(connection, C_DISCONNECTING, CS_HARD);
		if (rv < SS_SUCCESS && rv != SS_ALREADY_STANDALONE)
			drbd_err(connection, "Failed to disconnect: %s\n", drbd_set_st_err_str(rv));
	}

	/* Step 3 */
	list_for_each_entry_safe(connection, n, &connections_wait_list, remove_net_list) {
		list_del_init(&connection->remove_net_list);

		/* Wait here for StandAlone: a path can only be removed if it's not established */
		wait_event(connection->resource->state_wait, connection->cstate[NOW] == C_STANDALONE);

		mutex_lock(&connection->resource->adm_mutex);
		mutex_lock(&connection->resource->conf_update);
		drbd_remove_all_paths(connection);
		mutex_unlock(&connection->resource->conf_update);
		mutex_unlock(&connection->resource->adm_mutex);

		kref_debug_put(&connection->kref_debug, 16);
		kref_put(&connection->kref, drbd_destroy_connection);
	}
}

void drbd_queue_unplug(struct drbd_device *device)
{
	struct drbd_resource *resource = device->resource;
	struct drbd_connection *connection;
	u64 dagtag_sector;

	dagtag_sector = resource->dagtag_sector;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		/* use the "next" slot */
		unsigned int i = !connection->todo.unplug_slot;

		connection->todo.unplug_dagtag_sector[i] = dagtag_sector;
		wake_up(&connection->sender_work.q_wait);
	}
	rcu_read_unlock();
}

static void drbd_set_defaults(struct drbd_device *device)
{
	device->disk_state[NOW] = D_DISKLESS;
}

static void drbd_destroy_mempools(void)
{
	bioset_exit(&drbd_peer_bio_set);
	bioset_exit(&drbd_io_bio_set);
	bioset_exit(&drbd_md_io_bio_set);
	mempool_exit(&drbd_buffer_page_pool);
	mempool_exit(&drbd_md_io_page_pool);
	mempool_exit(&drbd_ee_mempool);
	mempool_exit(&drbd_request_mempool);
	kmem_cache_destroy(drbd_ee_cache);
	kmem_cache_destroy(drbd_request_cache);
	kmem_cache_destroy(drbd_al_ext_cache);

	drbd_ee_cache        = NULL;
	drbd_request_cache   = NULL;
	drbd_al_ext_cache    = NULL;
}

static int drbd_create_mempools(void)
{
	const int number = (DRBD_MAX_BIO_SIZE/PAGE_SIZE) * drbd_minor_count;
	int ret;

	/* caches */
	drbd_request_cache = kmem_cache_create(
		"drbd_req", sizeof(struct drbd_request), 0, 0, NULL);
	if (drbd_request_cache == NULL)
		goto Enomem;

	drbd_ee_cache = kmem_cache_create(
		"drbd_ee", sizeof(struct drbd_peer_request), 0, 0, NULL);
	if (drbd_ee_cache == NULL)
		goto Enomem;

	drbd_al_ext_cache = kmem_cache_create(
		"drbd_al", sizeof(struct al_extent), 0, 0, NULL);
	if (drbd_al_ext_cache == NULL)
		goto Enomem;

	/* mempools */
	ret = bioset_init(&drbd_io_bio_set, BIO_POOL_SIZE, 0, 0);
	if (ret)
		goto Enomem;

	ret = bioset_init(&drbd_md_io_bio_set, DRBD_MIN_POOL_PAGES, 0,
			  BIOSET_NEED_BVECS);
	if (ret)
		goto Enomem;

	ret = bioset_init(&drbd_peer_bio_set, BIO_POOL_SIZE,
			  offsetof(struct drbd_peer_bio, bio), BIOSET_NEED_BVECS);
	if (ret)
		goto Enomem;

	ret = mempool_init_page_pool(&drbd_md_io_page_pool, DRBD_MIN_POOL_PAGES, 0);
	if (ret)
		goto Enomem;
	ret = mempool_init_page_pool(&drbd_buffer_page_pool, number, 0);
	if (ret)
		goto Enomem;

	ret = mempool_init_slab_pool(&drbd_request_mempool, number,
				     drbd_request_cache);
	if (ret)
		goto Enomem;

	ret = mempool_init_slab_pool(&drbd_ee_mempool, number, drbd_ee_cache);
	if (ret)
		goto Enomem;

	return 0;

Enomem:
	drbd_destroy_mempools(); /* in case we allocated some */
	return -ENOMEM;
}

static void free_peer_device(struct drbd_peer_device *peer_device)
{
	if (test_and_clear_bit(HOLDING_UUID_READ_LOCK, peer_device->flags))
		up_read_non_owner(&peer_device->device->uuid_sem);

	/* No reader can see the peer device any more. */
	kfree(rcu_dereference_protected(peer_device->rs_plan_s, 1));
	kfree(rcu_dereference_protected(peer_device->conf, 1));
	kfree(peer_device);
}

static void drbd_device_finalize_work_fn(struct work_struct *work)
{
	struct drbd_device *device = container_of(work, struct drbd_device, finalize_work);
	struct drbd_resource *resource = device->resource;

	/* ldev_safe: no other contexts can access */
	drbd_bm_free(device);

	put_disk(device->vdisk);

	kfree(device);

	kref_debug_put(&resource->kref_debug, 4);
	kref_put(&resource->kref, drbd_destroy_resource);
}

/* may not sleep, called from call_rcu. */
void drbd_destroy_device(struct kref *kref)
{
	struct drbd_device *device = container_of(kref, struct drbd_device, kref);
	struct drbd_peer_device *peer_device, *tmp;

	/* cleanup stuff that may have been allocated during
	 * device (re-)configuration or state changes */

#ifdef CONFIG_DRBD_COMPAT_84
	if (device->resource->res_opts.drbd8_compat_mode)
		atomic_dec(&nr_drbd8_devices);
#endif

	free_openers(device);

	lc_destroy(device->act_log);
	for_each_peer_device_safe(peer_device, tmp, device) {
		kref_debug_put(&peer_device->connection->kref_debug, 3);
		kref_put(&peer_device->connection->kref, drbd_destroy_connection);
		free_peer_device(peer_device);
	}

	__free_page(device->md_io.page);
	kref_debug_destroy(&device->kref_debug);

	INIT_WORK(&device->finalize_work, drbd_device_finalize_work_fn);
	schedule_work(&device->finalize_work);
}

void drbd_destroy_resource(struct kref *kref)
{
	struct drbd_resource *resource = container_of(kref, struct drbd_resource, kref);

	idr_destroy(&resource->devices);
	free_cpumask_var(resource->cpu_mask);
	kfree(resource->name);
	kref_debug_destroy(&resource->kref_debug);
	kfree(resource);
	module_put(THIS_MODULE);
}

void drbd_reclaim_resource(struct rcu_head *rp)
{
	struct drbd_resource *resource = container_of(rp, struct drbd_resource, rcu);

	drbd_thread_stop_nowait(&resource->worker);

	mempool_free(resource->peer_ack_req, &drbd_request_mempool);
	kref_debug_put(&resource->kref_debug, 8);
	kref_put(&resource->kref, drbd_destroy_resource);
}

/* One global retry thread, if we need to push back some bio and have it
 * reinserted through our make request function.
 */
static struct retry_worker {
	struct workqueue_struct *wq;
	struct work_struct worker;

	spinlock_t lock;
	struct list_head writes;
} retry;

static void do_retry(struct work_struct *ws)
{
	struct retry_worker *retry = container_of(ws, struct retry_worker, worker);
	LIST_HEAD(writes);
	struct drbd_request *req, *tmp;

	spin_lock_irq(&retry->lock);
	list_splice_init(&retry->writes, &writes);
	spin_unlock_irq(&retry->lock);

	list_for_each_entry_safe(req, tmp, &writes, list) {
		struct drbd_device *device = req->device;
		struct drbd_resource *resource = device->resource;
		struct bio *bio = req->master_bio;
		unsigned long start_jif = req->start_jif;
		bool expected;

		ktime_var_assign_for_accounting(start_kt, req->start_kt);

		/* No locking when accessing local_rq_state & net_rq_state, since
		 * this request is not active at the moment. */
		expected =
			expect(device, atomic_read(&req->completion_ref) == 0) &&
			expect(device, req->local_rq_state & RQ_POSTPONED) &&
			expect(device, (req->local_rq_state & RQ_LOCAL_PENDING) == 0 ||
			       (req->local_rq_state & RQ_LOCAL_ABORTED) != 0);

		if (!expected)
			drbd_err(device, "req=%p completion_ref=%d rq_state=%x\n",
				req, atomic_read(&req->completion_ref),
				req->local_rq_state);

		/* We still need to put one done reference associated with the
		 * "completion_ref" going zero in the code path that queued it
		 * here.  The request object may still be referenced by a
		 * frozen local req->private_bio, in case we force-detached.
		 */
		read_lock_irq(&resource->state_rwlock);
		drbd_put_ref_tl_walk(req, 1, 0);
		read_unlock_irq(&resource->state_rwlock);

		/* A single suspended or otherwise blocking device may stall
		 * all others as well. This code path is to recover from a
		 * situation that "should not happen": concurrent writes in
		 * multi-primary setup. It is also used for retrying failed
		 * reads. If it turns out to be an issue, we can do per
		 * resource (replication group) or per device (minor) retry
		 * workqueues instead.
		 */

		/* We are not just doing submit_bio_noacct(),
		 * as we want to keep the start_time information. */
		__drbd_make_request(device, bio, start_kt, start_jif);
	}
}

/* called via drbd_req_put_completion_ref() */
void drbd_restart_request(struct drbd_request *req)
{
	struct drbd_device *device = req->device;
	struct drbd_resource *resource = device->resource;
	bool susp = drbd_suspended(device);
	unsigned long flags;

	spin_lock_irqsave(&retry.lock, flags);
	list_move_tail(&req->list, susp ? &resource->suspended_reqs : &retry.writes);
	spin_unlock_irqrestore(&retry.lock, flags);

	/* Drop the extra reference that would otherwise
	 * have been dropped by complete_master_bio.
	 * do_retry() needs to grab a new one. */
	dec_ap_bio(req->device, bio_data_dir(req->master_bio));

	if (!susp)
		queue_work(retry.wq, &retry.worker);
}

void drbd_restart_suspended_reqs(struct drbd_resource *resource)
{
	unsigned long flags;

	spin_lock_irqsave(&retry.lock, flags);
	list_splice_init(&resource->suspended_reqs, &retry.writes);
	spin_unlock_irqrestore(&retry.lock, flags);

	queue_work(retry.wq, &retry.worker);
}

static void drbd_cleanup(void)
{
	/* first remove proc,
	 * drbdsetup uses its presence to detect
	 * whether DRBD is loaded.
	 * If we would get stuck in proc removal,
	 * but have netlink already deregistered,
	 * some drbdsetup commands may wait forever
	 * for an answer.
	 */
	if (drbd_proc)
		remove_proc_entry("drbd", NULL);

	if (retry.wq)
		destroy_workqueue(retry.wq);

	drbd_nl_drbd2_exit();
	drbd_nl_legacy_exit();
	drbd_debugfs_cleanup();

	unregister_pernet_device(&drbd_pernet_ops);

	drbd_destroy_mempools();
	if (ping_ack_sender)
		destroy_workqueue(ping_ack_sender);
	unregister_blkdev(DRBD_MAJOR, "drbd");

	idr_destroy(&drbd_devices);

	pr_info("module cleanup done.\n");
}

static void drbd_init_workqueue(struct drbd_work_queue *wq)
{
	spin_lock_init(&wq->q_lock);
	INIT_LIST_HEAD(&wq->q);
	init_waitqueue_head(&wq->q_wait);
}

struct completion_work {
	struct drbd_work w;
	struct completion done;
};

static int w_complete(struct drbd_work *w, int cancel)
{
	struct completion_work *completion_work =
		container_of(w, struct completion_work, w);

	complete(&completion_work->done);
	return 0;
}

void drbd_queue_work(struct drbd_work_queue *q, struct drbd_work *w)
{
	unsigned long flags;

	spin_lock_irqsave(&q->q_lock, flags);
	list_add_tail(&w->list, &q->q);
	spin_unlock_irqrestore(&q->q_lock, flags);
	wake_up(&q->q_wait);
}

void drbd_flush_workqueue(struct drbd_work_queue *work_queue)
{
	struct completion_work completion_work;

	completion_work.w.cb = w_complete;
	init_completion(&completion_work.done);
	drbd_queue_work(work_queue, &completion_work.w);
	wait_for_completion(&completion_work.done);
}

void drbd_flush_workqueue_interruptible(struct drbd_device *device)
{
	struct completion_work completion_work;
	int err;

	completion_work.w.cb = w_complete;
	init_completion(&completion_work.done);
	drbd_queue_work(&device->resource->work, &completion_work.w);
	err = wait_for_completion_interruptible(&completion_work.done);
	if (err == -ERESTARTSYS) {
		set_bit(ABORT_MDIO, &device->flags);
		wake_up_all(&device->misc_wait);
		wait_for_completion(&completion_work.done);
		clear_bit(ABORT_MDIO, &device->flags);
	}
}

struct drbd_resource *drbd_find_resource(const char *name)
{
	struct drbd_resource *resource;

	if (!name || !name[0])
		return NULL;

	rcu_read_lock();
	for_each_resource_rcu(resource, &drbd_resources) {
		if (!strcmp(resource->name, name)) {
			kref_get(&resource->kref);
			goto found;
		}
	}
	resource = NULL;
found:
	rcu_read_unlock();
	return resource;
}

static void drbd_put_send_buffers(struct drbd_connection *connection)
{
	unsigned int i;

	for (i = DATA_STREAM; i <= CONTROL_STREAM ; i++) {
		if (connection->send_buffer[i].page) {
			put_page(connection->send_buffer[i].page);
			connection->send_buffer[i].page = NULL;
		}
	}
}

static int drbd_alloc_send_buffers(struct drbd_connection *connection)
{
	unsigned int i;

	for (i = DATA_STREAM; i <= CONTROL_STREAM ; i++) {
		struct page *page;

		page = alloc_page(GFP_KERNEL);
		if (!page) {
			drbd_put_send_buffers(connection);
			return -ENOMEM;
		}
		connection->send_buffer[i].page = page;
		connection->send_buffer[i].unsent =
		connection->send_buffer[i].pos = page_address(page);
	}

	return 0;
}

void drbd_flush_peer_acks(struct drbd_resource *resource)
{
	spin_lock_irq(&resource->peer_ack_lock);
	if (resource->peer_ack_req) {
		resource->last_peer_acked_dagtag = resource->peer_ack_req->dagtag_sector;
		drbd_queue_peer_ack(resource, resource->peer_ack_req);
		resource->peer_ack_req = NULL;
	}
	spin_unlock_irq(&resource->peer_ack_lock);
}

static void peer_ack_timer_fn(struct timer_list *t)
{
	struct drbd_resource *resource = timer_container_of(resource, t, peer_ack_timer);

	drbd_flush_peer_acks(resource);
}

/*
 * The digest algorithms DRBD supports long-term for verify-alg, csums-alg and
 * data-integrity-alg. Other algorithms still work, but are deprecated.
 */
static const char * const drbd_digest_algs[] = {
	"crc32c", "crct10dif", "md5", "sha1", "sha256", "sha384", "sha512",
};

/**
 * drbd_alloc_digest() - Allocate an unkeyed hash for verify, csums or integrity
 * @connection: Connection the hash is used on, for log messages
 * @name: Algorithm name, from the configuration or from the peer
 * @option: Configuration option the name belongs to, for log messages
 * @from_peer: Whether the name was received from the peer
 *
 * Returns the hash, ERR_PTR(-ENOKEY) for an algorithm that needs a key, or
 * another ERR_PTR() if the algorithm is not available.
 */
struct crypto_shash *drbd_alloc_digest(struct drbd_connection *connection, const char *name,
				       const char *option, bool from_peer)
{
	struct crypto_shash *tfm;

	tfm = crypto_alloc_shash(name, 0, 0);
	if (IS_ERR(tfm))
		return tfm;

	/* Without a key, every operation of a keyed hash fails. */
	if (crypto_shash_get_flags(tfm) & CRYPTO_TFM_NEED_KEY) {
		crypto_free_shash(tfm);
		return ERR_PTR(-ENOKEY);
	}

	if (match_string(drbd_digest_algs, ARRAY_SIZE(drbd_digest_algs), name) < 0)
		drbd_warn(connection,
			  "%s '%s'%s is deprecated and support for it will be removed; if you need it, please report to drbd-dev@lists.linux.dev\n",
			  option, name, from_peer ? " (requested by peer)" : "");

	return tfm;
}

void conn_free_crypto(struct drbd_connection *connection)
{
	crypto_free_shash(connection->csums_tfm);
	crypto_free_shash(connection->verify_tfm);
	crypto_free_shash(connection->cram_hmac_tfm);
	crypto_free_shash(connection->integrity_tfm);
	crypto_free_shash(connection->peer_integrity_tfm);
	kfree(connection->int_dig_in);
	kfree(connection->int_dig_vv);

	connection->csums_tfm = NULL;
	connection->verify_tfm = NULL;
	connection->cram_hmac_tfm = NULL;
	connection->integrity_tfm = NULL;
	connection->peer_integrity_tfm = NULL;
	connection->int_dig_in = NULL;
	connection->int_dig_vv = NULL;
}

static void wake_all_device_misc(struct drbd_resource *resource)
{
	struct drbd_device *device;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr)
		wake_up(&device->misc_wait);
	rcu_read_unlock();
}

int set_resource_options(struct drbd_resource *resource, struct drbd_res_opts *res_opts,
			 const char *tag)
{
	struct drbd_connection *connection;
	cpumask_var_t new_cpu_mask;
	int err;
	bool wake_device_misc = false;
	bool force_state_recalc = false;
	bool keep_cpu_mask;
	unsigned long irq_flags;
	struct drbd_res_opts *old_opts = &resource->res_opts;

	if (!zalloc_cpumask_var(&new_cpu_mask, GFP_KERNEL))
		return -ENOMEM;

	/* silently ignore cpu mask on UP kernel */
	if (nr_cpu_ids > 1 && res_opts->cpu_mask[0] != 0) {
		err = bitmap_parse(res_opts->cpu_mask, DRBD_CPU_MASK_SIZE,
				   cpumask_bits(new_cpu_mask), nr_cpu_ids);
		if (err == -EOVERFLOW) {
			/* So what. mask it out. */
			cpumask_var_t tmp_cpu_mask;

			if (zalloc_cpumask_var(&tmp_cpu_mask, GFP_KERNEL)) {
				cpumask_setall(tmp_cpu_mask);
				cpumask_and(new_cpu_mask, new_cpu_mask, tmp_cpu_mask);
				drbd_warn(resource, "Overflow in bitmap_parse(%.12s%s), truncating to %u bits\n",
					res_opts->cpu_mask,
					strlen(res_opts->cpu_mask) > 12 ? "..." : "",
					nr_cpu_ids);
				free_cpumask_var(tmp_cpu_mask);
				err = 0;
			}
		}
		if (err) {
			drbd_warn(resource, "bitmap_parse() failed with %d\n", err);
			/* retcode = ERR_CPU_MASK_PARSE; */
			goto fail;
		}
	}
	if (res_opts->nr_requests < DRBD_NR_REQUESTS_MIN)
		res_opts->nr_requests = DRBD_NR_REQUESTS_MIN;

	if (old_opts->quorum != res_opts->quorum ||
	    old_opts->on_no_quorum != res_opts->on_no_quorum)
		force_state_recalc = true;

	if (resource->res_opts.nr_requests < res_opts->nr_requests)
		wake_device_misc = true;

	/* Exclusive with drbd_connection_established_set_cpu() */
	mutex_lock(&resource->conf_update);
	keep_cpu_mask = res_opts->cpu_mask[0] == 0 && old_opts->cpu_mask[0] == 0 &&
		!cpumask_empty(resource->cpu_mask);
	resource->res_opts = *res_opts;
	if (cpumask_empty(new_cpu_mask) && !keep_cpu_mask)
		drbd_calc_cpu_mask(&new_cpu_mask, NUMA_NO_NODE, -1);
	if (!keep_cpu_mask && !cpumask_equal(resource->cpu_mask, new_cpu_mask)) {
		cpumask_copy(resource->cpu_mask, new_cpu_mask);
		resource->worker.reset_cpu_mask = 1;
		rcu_read_lock();
		for_each_connection_rcu(connection, resource) {
			connection->receiver.reset_cpu_mask = 1;
			connection->sender.reset_cpu_mask = 1;
		}
		rcu_read_unlock();
	}
	mutex_unlock(&resource->conf_update);
	err = 0;

	if (force_state_recalc) {
		begin_state_change(resource, &irq_flags, CS_VERBOSE | CS_FORCE_RECALC);
		end_state_change(resource, &irq_flags, tag);
	}

	if (wake_device_misc)
		wake_all_device_misc(resource);

fail:
	free_cpumask_var(new_cpu_mask);
	return err;

}

struct drbd_resource *drbd_create_resource(const char *name,
					   struct drbd_res_opts *res_opts)
{
	struct drbd_resource *resource;

	resource = kzalloc_obj(struct drbd_resource);
	if (!resource)
		goto fail;
	resource->name = kstrdup(name, GFP_KERNEL);
	if (!resource->name)
		goto fail_free_resource;
	if (!zalloc_cpumask_var(&resource->cpu_mask, GFP_KERNEL))
		goto fail_free_name;
	kref_init(&resource->kref);
	kref_debug_init(&resource->kref_debug, &resource->kref, &kref_class_resource);
	idr_init(&resource->devices);
	INIT_LIST_HEAD(&resource->connections);
	spin_lock_init(&resource->tl_update_lock);
	INIT_LIST_HEAD(&resource->transfer_log);
	spin_lock_init(&resource->peer_ack_lock);
	INIT_LIST_HEAD(&resource->peer_ack_req_list);
	INIT_LIST_HEAD(&resource->peer_ack_list);
	INIT_LIST_HEAD(&resource->peer_ack_work.list);
	spin_lock_init(&resource->send_oos_lock);
	INIT_LIST_HEAD(&resource->send_oos);
	resource->peer_ack_work.cb = w_queue_peer_ack;
	timer_setup(&resource->peer_ack_timer, peer_ack_timer_fn, 0);
	spin_lock_init(&resource->initiator_flush_lock);
	sema_init(&resource->state_sem, 1);
	resource->role[NOW] = R_SECONDARY;
	resource->max_node_id = res_opts->drbd8_compat_mode ? 1 : res_opts->node_id;
	resource->twopc_reply.initiator_node_id = -1;
	mutex_init(&resource->conf_update);
	mutex_init(&resource->adm_mutex);
	mutex_init(&resource->open_release);
	rwlock_init(&resource->state_rwlock);
	INIT_LIST_HEAD(&resource->listeners);
	spin_lock_init(&resource->listeners_lock);
	init_waitqueue_head(&resource->state_wait);
	init_waitqueue_head(&resource->twopc_wait);
	init_waitqueue_head(&resource->barrier_wait);
	timer_setup(&resource->twopc_timer, twopc_timer_fn, 0);
	INIT_WORK(&resource->twopc_work, nested_twopc_work);
	drbd_init_workqueue(&resource->work);
	drbd_thread_init(resource, &resource->worker, drbd_worker, "worker");
	spin_lock_init(&resource->current_tle_lock);
	resource->cached_min_aggreed_protocol_version = drbd_protocol_version_min;
	/* members is a bit mask of the "seen" nodes in this resource.
	 * In drbd8 compatibility mode, we only have one peer, so we can
	 * set this to 1. */
	resource->members = res_opts->drbd8_compat_mode ? 1 : NODE_MASK(res_opts->node_id);
	INIT_WORK(&resource->empty_twopc, drbd_empty_twopc_work_fn);
	INIT_WORK(&resource->resume_twopc, drbd_resume_twopc_work_fn);
	INIT_LIST_HEAD(&resource->suspended_reqs);

	ratelimit_state_init(&resource->ratelimit[D_RL_R_GENERIC], 5*HZ, 10);


	/* lock_order_ok: drbd_adm_new_resource() holds resources_mutex here,
	 * and the state change in set_resource_options() takes state_sem,
	 * while drbd_start_resync() takes resources_mutex under state_sem.
	 * This resource is not on drbd_resources yet, so nobody else can
	 * hold its state_sem, and the two orders can not deadlock.
	 */
	if (set_resource_options(resource, res_opts, "create-resource"))
		goto fail_free_cpumask;

	drbd_debugfs_resource_add(resource);
	drbd_thread_start(&resource->worker);

	list_add_tail_rcu(&resource->resources, &drbd_resources);

	return resource;

fail_free_cpumask:
	kref_debug_destroy(&resource->kref_debug);
	free_cpumask_var(resource->cpu_mask);
fail_free_name:
	kfree(resource->name);
fail_free_resource:
	kfree(resource);
fail:
	return NULL;
}

/* caller must be under adm_mutex */
struct drbd_connection *drbd_create_connection(struct drbd_resource *resource,
					       struct drbd_transport_class *tc)
{
	struct drbd_connection *connection;
	int size;

	size = sizeof(*connection) - sizeof(connection->transport) + tc->instance_size;
	connection = kzalloc(size, GFP_KERNEL);
	if (!connection)
		return NULL;

	ratelimit_state_init(&connection->ratelimit[D_RL_C_GENERIC], 5*HZ, /* no burst */ 1);

	if (drbd_alloc_send_buffers(connection))
		goto fail;

	connection->current_epoch = kzalloc_obj(struct drbd_epoch);
	if (!connection->current_epoch)
		goto fail;

	INIT_LIST_HEAD(&connection->current_epoch->list);
	connection->epochs = 1;
	spin_lock_init(&connection->epoch_lock);

	INIT_LIST_HEAD(&connection->todo.work_list);
	connection->todo.req = NULL;

	atomic_set(&connection->ap_in_flight, 0);
	atomic_set(&connection->rs_in_flight, 0);
	connection->send.seen_any_write_yet = false;
	connection->send.current_epoch_nr = 0;
	connection->send.current_epoch_writes = 0;
	connection->send.current_dagtag_sector =
		resource->dagtag_sector - ((BIO_MAX_VECS << PAGE_SHIFT) >> SECTOR_SHIFT) - 1;

	connection->cstate[NOW] = C_STANDALONE;
	connection->peer_role[NOW] = R_UNKNOWN;
	idr_init(&connection->peer_devices);

	drbd_init_workqueue(&connection->sender_work);
	mutex_init(&connection->mutex[DATA_STREAM]);
	mutex_init(&connection->mutex[CONTROL_STREAM]);

	INIT_LIST_HEAD(&connection->connect_timer_work.list);
	timer_setup(&connection->connect_timer, connect_timer_fn, 0);

	drbd_thread_init(resource, &connection->receiver, drbd_receiver, "receiver");
	connection->receiver.connection = connection;
	drbd_thread_init(resource, &connection->sender, drbd_sender, "sender");
	connection->sender.connection = connection;
	spin_lock_init(&connection->primary_flush_lock);
	spin_lock_init(&connection->flush_ack_lock);
	spin_lock_init(&connection->peer_reqs_lock);
	INIT_LIST_HEAD(&connection->peer_requests);
	INIT_LIST_HEAD(&connection->peer_reads);
	INIT_LIST_HEAD(&connection->connections);
	INIT_LIST_HEAD(&connection->done_ee);
	INIT_LIST_HEAD(&connection->dagtag_wait_ee);
	INIT_LIST_HEAD(&connection->source_wait_ee);
	INIT_LIST_HEAD(&connection->dagtag_wait_reqs);
	INIT_LIST_HEAD(&connection->remove_net_list);
	init_waitqueue_head(&connection->ee_wait);
	init_waitqueue_head(&connection->pp_wait);

	connection->net_irq_cpu = -1;

	kref_init(&connection->kref);
	kref_debug_init(&connection->kref_debug, &connection->kref, &kref_class_connection);

	INIT_WORK(&connection->peer_ack_work, drbd_send_peer_ack_wf);
	INIT_LIST_HEAD(&connection->send_oos_work.list);
	connection->send_oos_work.cb = drbd_send_out_of_sync_wf;
	INIT_LIST_HEAD(&connection->flush_ack_work.list);
	connection->flush_ack_work.cb = drbd_flush_ack_wf;
	INIT_WORK(&connection->send_acks_work, drbd_send_acks_wf);
	INIT_WORK(&connection->send_ping_ack_work, drbd_send_ping_ack_wf);
	INIT_WORK(&connection->send_ping_work, drbd_send_ping_wf);

	INIT_LIST_HEAD(&connection->send_dagtag_work.list);
	connection->send_dagtag_work.cb = w_send_dagtag;

	spin_lock_init(&connection->advance_cache_ptr_lock);

	kref_get(&resource->kref);
	kref_debug_get(&resource->kref_debug, 3);
	connection->resource = resource;
	connection->after_reconciliation.lost_node_id = -1;
	connection->reconcile_handshake.lost_node_id = -1;
	connection->reconcile_handshake.sent_lost_node = false;
	connection->reconcile_decided.lost_node_id = -1;

	connection->reassemble_buffer.buffer = (u8 *)&connection->reassemble_buffer_bytes;

	INIT_LIST_HEAD(&connection->transport.paths);
	connection->transport.log_prefix = resource->name;
	if (tc->ops.init(&connection->transport))
		goto fail;
	drbd_connection_update_rx_alignment(resource, connection);

	return connection;

fail:
	drbd_put_send_buffers(connection);
	kfree(connection->current_epoch);
	kfree(connection);

	return NULL;
}

/**
 * drbd_transport_shutdown() - Free the transport specific members (e.g., sockets) of a connection
 * @connection: The connection to shut down
 * @op: The operation. Only close the connection or destroy the whole transport
 *
 * Must be called with conf_update held.
 */
void drbd_transport_shutdown(struct drbd_connection *connection, enum drbd_tr_free_op op)
{
	struct drbd_transport *transport = &connection->transport;

	lockdep_assert_held(&connection->resource->conf_update);

	mutex_lock(&connection->mutex[DATA_STREAM]);
	mutex_lock(&connection->mutex[CONTROL_STREAM]);

	/* With both stream mutexes held, a prepared packet was abandoned:
	 * its header was never written, so it must not reach the wire.
	 */
	cancel_send_buffer(connection, DATA_STREAM);
	cancel_send_buffer(connection, CONTROL_STREAM);

	/* Ignore send errors, if any: we are shutting down. */
	flush_send_buffer(connection, DATA_STREAM);
	flush_send_buffer(connection, CONTROL_STREAM);

	/* Holding conf_update ensures that paths list is not modified concurrently. */
	transport->class->ops.free(transport, op);
	if (op == DESTROY_TRANSPORT) {
		drbd_remove_all_paths(connection);

		/* Wait for the delayed drbd_reclaim_path() calls. */
		rcu_barrier();
		drbd_put_transport_class(transport->class);
	}

	mutex_unlock(&connection->mutex[CONTROL_STREAM]);
	mutex_unlock(&connection->mutex[DATA_STREAM]);
}

/**
 * drbd_transport_drain() - Discard received data until the peer closes the connection
 * @connection: The connection we sent a disconnect (P_TWOPC_COMMIT or P_DISCONNECT)
 *
 * Closing a TCP socket with unread data in its receive queue resets the
 * connection. The peer, that has yet to process our disconnect, may then fail
 * a send and see a network failure instead of the disconnect. Keep the
 * sockets open until the peer has processed the disconnect and closed them,
 * at most for the ping timeout, or until drbd_transport_abort_drain().
 */
void drbd_transport_drain(struct drbd_connection *connection)
{
	struct drbd_transport *transport = &connection->transport;
	struct drbd_transport_ops *tr_ops = &transport->class->ops;
	unsigned long deadline;
	struct drbd_net_conf *nc;
	long timeout = 0;
	void *buf;
	int rv;

	if (!transport->class->drain_before_close)
		return;

	rcu_read_lock();
	nc = rcu_dereference(transport->net_conf);
	if (nc)
		timeout = nc->ping_timeo * HZ / 10;
	rcu_read_unlock();
	if (!timeout)
		return;

	deadline = jiffies + timeout;
	while (time_before(jiffies, deadline)) {
		/* Signals from stopping the receiver are expected here; only
		 * drbd_transport_abort_drain() ends the wait early.
		 */
		flush_signals(current);
		if (test_bit(ABORT_DRAIN, &connection->flags)) {
			drbd_info(connection, "Stopped waiting for the peer to close\n");
			return;
		}
		tr_ops->set_rcvtimeo(transport, DATA_STREAM, max_t(long, deadline - jiffies, 1));
		rv = tr_ops->recv(transport, DATA_STREAM, &buf, DRBD_SOCKET_BUFFER_SIZE, 0);
		if (rv == 0)
			return;
		if (rv < 0 && rv != -EAGAIN && rv != -EINTR && rv != -ERESTARTSYS)
			return;
	}
	drbd_warn(connection, "Peer did not close the connection in time\n");
}

void drbd_transport_abort_drain(struct drbd_connection *connection)
{
	struct drbd_thread *thi = &connection->receiver;
	unsigned long flags;

	set_bit(ABORT_DRAIN, &connection->flags);
	/* Only a disconnecting receiver drains; do not disturb a running one */
	if (connection->cstate[NOW] != C_DISCONNECTING)
		return;
	spin_lock_irqsave(&thi->t_lock, flags);
	if (thi->task && thi->task != current)
		send_sig(DRBD_SIGKILL, thi->task, 1);
	spin_unlock_irqrestore(&thi->t_lock, flags);
}

void drbd_destroy_path(struct kref *kref)
{
	struct drbd_path *path = container_of(kref, struct drbd_path, kref);
	struct drbd_connection *connection =
		container_of(path->transport, struct drbd_connection, transport);

	kref_debug_put(&connection->kref_debug, 17);
	kref_put(&connection->kref, drbd_destroy_connection);
	kfree(path);
}

/* The last ref might be dropped from atomic context, no sleeping functions here */
void drbd_destroy_connection(struct kref *kref)
{
	struct drbd_connection *connection = container_of(kref, struct drbd_connection, kref);
	struct drbd_resource *resource = connection->resource;
	struct drbd_peer_device *peer_device;
	int vnr;

	if (atomic_read(&connection->current_epoch->epoch_size) !=  0)
		drbd_err(connection, "epoch_size:%d\n", atomic_read(&connection->current_epoch->epoch_size));
	kfree(connection->current_epoch);

	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		struct drbd_device *device = peer_device->device;

		free_peer_device(peer_device);
		kref_debug_put(&device->kref_debug, 1);
		kref_put(&device->kref, drbd_destroy_device);
	}
	idr_destroy(&connection->peer_devices);

	kfree(rcu_dereference_protected(connection->transport.net_conf, 1));
	kref_debug_destroy(&connection->kref_debug);
	kfree(connection);
	kref_debug_put(&resource->kref_debug, 3);
	kref_put(&resource->kref, drbd_destroy_resource);
}

struct drbd_peer_device *create_peer_device(struct drbd_device *device, struct drbd_connection *connection)
{
	struct drbd_peer_device *peer_device;
	int err;

	peer_device = kzalloc_obj(struct drbd_peer_device);
	if (!peer_device)
		return NULL;

	peer_device->connection = connection;
	peer_device->device = device;
	peer_device->disk_state[NOW] = D_UNKNOWN;
	peer_device->repl_state[NOW] = L_OFF;
	peer_device->replication[NOW] = true;
	peer_device->peer_replication[NOW] = true;
	spin_lock_init(&peer_device->peer_seq_lock);
	mutex_init(&peer_device->peer_attach_send_mutex);

	ratelimit_state_init(&peer_device->ratelimit[D_RL_PD_GENERIC], 5*HZ, /* no burst */ 1);

	err = drbd_create_peer_device_default_config(peer_device);
	if (err) {
		kfree(peer_device);
		return NULL;
	}

	timer_setup(&peer_device->start_resync_timer, start_resync_timer_fn, 0);
	timer_setup(&peer_device->wf_bitmap_t_timer, wf_bitmap_t_timer_fn, 0);

	INIT_LIST_HEAD(&peer_device->resync_work.list);
	peer_device->resync_work.cb  = w_resync_timer;
	timer_setup(&peer_device->resync_timer, resync_timer_fn, 0);

	INIT_LIST_HEAD(&peer_device->propagate_uuids_work.list);
	peer_device->propagate_uuids_work.cb = w_send_uuids;

	atomic_set(&peer_device->ap_pending_cnt, 0);
	atomic_set(&peer_device->unacked_cnt, 0);
	atomic_set(&peer_device->rs_pending_cnt, 0);

	INIT_LIST_HEAD(&peer_device->resync_requests);
	INIT_LIST_HEAD(&peer_device->rs_wait_flush);
	atomic_set(&peer_device->rs_wait_flush_sect, 0);

	atomic_set(&peer_device->rs_sect_in, 0);
	atomic_set(&peer_device->rs_sect_parked, 0);
	atomic_set(&peer_device->rs_read_sect_held, 0);

	peer_device->bitmap_index = -1;
	peer_device->comm_day0_node_id = -1;
	peer_device->resync_finished_pdsk = D_UNKNOWN;

	peer_device->q_limits.physical_block_size = SECTOR_SIZE;
	peer_device->q_limits.logical_block_size = SECTOR_SIZE;
	peer_device->q_limits.alignment_offset = 0;
	peer_device->q_limits.io_min = SECTOR_SIZE;
	peer_device->q_limits.io_opt = PAGE_SIZE;
	peer_device->q_limits.max_bio_size = DRBD_MAX_BIO_SIZE;

	return peer_device;
}

static void drbd_ldev_destroy(struct work_struct *ws)
{
	struct drbd_device *device = container_of(ws, struct drbd_device, ldev_destroy_work);

	/* ldev_safe: destroying the bitmap */
	drbd_bm_free(device);
	lc_destroy(device->act_log);
	device->act_log = NULL;
	/* ldev_safe: destroying ldev */
	drbd_backing_dev_free(device, device->ldev);
	/* ldev_safe: final teardown, no other user possible */
	device->ldev = NULL;
	drbd_resource_update_rx_alignment(device->resource);

	clear_bit(GOING_DISKLESS, &device->flags);
	wake_up(&device->misc_wait);
	kref_put(&device->kref, drbd_destroy_device);
}

static int init_conflict_submitter(struct drbd_device *device)
{
	/* Short name so that it is recognizable from the first 15 characters. */
	device->submit_conflict.wq =
		alloc_ordered_workqueue("drbd%u_sc", WQ_MEM_RECLAIM, device->minor);
	if (!device->submit_conflict.wq)
		return -ENOMEM;
	INIT_WORK(&device->submit_conflict.worker, drbd_do_submit_conflict);
	INIT_LIST_HEAD(&device->submit_conflict.resync_writes);
	INIT_LIST_HEAD(&device->submit_conflict.resync_reads);
	INIT_LIST_HEAD(&device->submit_conflict.writes);
	INIT_LIST_HEAD(&device->submit_conflict.peer_writes);
	spin_lock_init(&device->submit_conflict.lock);
	return 0;
}

static int init_submitter(struct drbd_device *device)
{
	device->submit.wq =
		alloc_ordered_workqueue("drbd%u_submit", WQ_MEM_RECLAIM, device->minor);
	if (!device->submit.wq)
		return -ENOMEM;
	INIT_WORK(&device->submit.worker, do_submit);
	INIT_LIST_HEAD(&device->submit.writes);
	INIT_LIST_HEAD(&device->submit.peer_writes);
	spin_lock_init(&device->submit.lock);
	return 0;
}

enum drbd_ret_code drbd_create_device(struct drbd_adm_ctx *adm_ctx, unsigned int minor,
				      struct drbd_device_conf *device_conf,
				      struct drbd_device **p_device)
{
	struct drbd_resource *resource = adm_ctx->resource;
	struct drbd_connection *connection;
	struct drbd_device *device;
	struct drbd_peer_device *peer_device, *tmp_peer_device;
	struct gendisk *disk;
	LIST_HEAD(peer_devices);
	LIST_HEAD(tmp);
	int id;
	int vnr = adm_ctx->volume;
	enum drbd_ret_code err = ERR_NOMEM;
	bool locked = false;

	lockdep_assert_held(&resource->conf_update);

	device = minor_to_device(minor);
	if (device)
		return ERR_MINOR_OR_VOLUME_EXISTS;

	/* GFP_KERNEL, we are outside of all write-out paths */
	device = kzalloc_obj(struct drbd_device);
	if (!device)
		return ERR_NOMEM;
	kref_init(&device->kref);
	kref_debug_init(&device->kref_debug, &device->kref, &kref_class_device);

	ratelimit_state_init(&device->ratelimit[D_RL_D_GENERIC], 5*HZ, /* no burst */ 1);
	ratelimit_state_init(&device->ratelimit[D_RL_D_METADATA], 5*HZ, 10);
	ratelimit_state_init(&device->ratelimit[D_RL_D_BACKEND], 5*HZ, 10);

	kref_get(&resource->kref);
	kref_debug_get(&resource->kref_debug, 4);
	device->resource = resource;
	device->minor = minor;
	device->vnr = vnr;
	device->device_conf = *device_conf;

	drbd_set_defaults(device);

	atomic_set(&device->ap_bio_cnt[READ], 0);
	atomic_set(&device->ap_bio_cnt[WRITE], 0);
	atomic_set(&device->ap_actlog_cnt, 0);
	atomic_set(&device->wait_for_actlog, 0);
	atomic_set(&device->wait_for_actlog_ecnt, 0);
	atomic_set(&device->local_cnt, 0);
	atomic_set(&device->rs_sect_done, 0);
	atomic_set(&device->rs_sect_queued, 0);
	atomic_set(&device->rs_drain_sect, 0);
	device->rs_drain_since = ktime_get();
	atomic_set(&device->md_io.in_use, 0);

#ifdef CONFIG_DRBD_TIMING_STATS
	spin_lock_init(&device->timing_lock);
#endif
	spin_lock_init(&device->al_lock);
	spin_lock_init(&device->gen_obligation_lock);

	spin_lock_init(&device->pending_completion_lock);
	INIT_LIST_HEAD(&device->pending_master_completion[0]);
	INIT_LIST_HEAD(&device->pending_master_completion[1]);
	INIT_LIST_HEAD(&device->pending_completion[0]);
	INIT_LIST_HEAD(&device->pending_completion[1]);
	INIT_LIST_HEAD(&device->openers);
	spin_lock_init(&device->openers_lock);
	spin_lock_init(&device->peer_req_bio_completion_lock);

	atomic_set(&device->pending_bitmap_work.n, 0);
	spin_lock_init(&device->pending_bitmap_work.q_lock);
	INIT_LIST_HEAD(&device->pending_bitmap_work.q);

	timer_setup(&device->md_sync_timer, md_sync_timer_fn, 0);
	atomic_set(&device->bdev_flush_submitted, 0);
	atomic_set(&device->bdev_flush_completed, 0);
	timer_setup(&device->request_timer, request_timer_fn, 0);

	init_waitqueue_head(&device->misc_wait);
	init_waitqueue_head(&device->al_wait);
	init_waitqueue_head(&device->seq_wait);

	init_rwsem(&device->uuid_sem);

	disk = blk_alloc_disk(NULL, NUMA_NO_NODE);
	if (IS_ERR(disk)) {
		err = PTR_ERR(disk);
		goto out_no_disk;
	}

	INIT_WORK(&device->ldev_destroy_work, drbd_ldev_destroy);
	INIT_WORK(&device->try_get_resynced_work, drbd_try_get_resynced_work_fn);
	INIT_WORK(&device->rehandshake_work, drbd_rehandshake_work_fn);

	device->vdisk = disk;
	device->rq_queue = disk->queue;

	disk->major = DRBD_MAJOR;
	disk->first_minor = minor;
	disk->minors = 1;
	disk->fops = &drbd_ops;
	disk->flags |= GENHD_FL_NO_PART;
	sprintf(disk->disk_name, "drbd%d", minor);
	disk->private_data = device;

	device->md_io.page = alloc_page(GFP_KERNEL);
	if (!device->md_io.page)
		goto out_no_io_page;

	/* Just put in some sane default; should never be used. */
	device->last_bm_block_shift = BM_BLOCK_SHIFT_MIN;

	spin_lock_init(&device->interval_lock);
	device->read_requests = RB_ROOT;
	device->requests = RB_ROOT;

	BUG_ON(!mutex_is_locked(&resource->conf_update));
	for_each_connection(connection, resource) {
		peer_device = create_peer_device(device, connection);
		if (!peer_device)
			goto out_no_peer_device;
		list_add(&peer_device->peer_devices, &peer_devices);
	}

	/* Insert the new device into all idrs under state_rwlock write lock
	   to guarantee a consistent object model. idr_preload() doesn't help
	   because it can only guarantee that a single idr_alloc() will
	   succeed. This fails (and will be retried) if no memory is
	   immediately available.
	   Keep in mid that RCU readers might find the device in the moment
	   we add it to the resources->devices IDR!
	*/

	INIT_LIST_HEAD(&device->peer_devices);
	spin_lock_init(&device->pending_bmio_lock);
	INIT_LIST_HEAD(&device->pending_bitmap_io);

	locked = true;
	write_lock_irq(&resource->state_rwlock);
	spin_lock(&drbd_devices_lock);
	id = idr_alloc(&drbd_devices, device, minor, minor + 1, GFP_NOWAIT);
	spin_unlock(&drbd_devices_lock);
	if (id < 0) {
		if (id == -ENOSPC)
			err = ERR_MINOR_OR_VOLUME_EXISTS;
		goto out_no_minor_idr;
	}
	kref_get(&device->kref);
	kref_debug_get(&device->kref_debug, 1);

	id = idr_alloc(&resource->devices, device, vnr, vnr + 1, GFP_NOWAIT);
	if (id < 0) {
		if (id == -ENOSPC)
			err = ERR_MINOR_OR_VOLUME_EXISTS;
		goto out_idr_remove_minor;
	}
	kref_get(&device->kref);
	kref_debug_get(&device->kref_debug, 1);

	list_for_each_entry_safe(peer_device, tmp_peer_device, &peer_devices, peer_devices) {
		connection = peer_device->connection;
		id = idr_alloc(&connection->peer_devices, peer_device,
			       device->vnr, device->vnr + 1, GFP_NOWAIT);
		if (id < 0)
			goto out_remove_peer_device;
		list_del(&peer_device->peer_devices);
		list_add_rcu(&peer_device->peer_devices, &device->peer_devices);
		kref_get(&connection->kref);
		kref_debug_get(&connection->kref_debug, 3);
		kref_get(&device->kref);
		kref_debug_get(&device->kref_debug, 1);
	}
	write_unlock_irq(&resource->state_rwlock);
	locked = false;

	if (init_conflict_submitter(device)) {
		err = ERR_NOMEM;
		goto out_remove_peer_device;
	}

	if (init_submitter(device)) {
		err = ERR_NOMEM;
		goto out_remove_peer_device;
	}

	err = add_disk(disk);
	if (err)
		goto out_destroy_submitter;
	device->have_quorum[OLD] =
	device->have_quorum[NEW] =
		(resource->res_opts.quorum == QOU_OFF);
	/* Real quorum, recomputed on the first state change. */
	device->quorum[OLD] =
	device->quorum[NEW] = false;

	for_each_peer_device(peer_device, device) {
		connection = peer_device->connection;
		peer_device->node_id = connection->peer_node_id;

		if (connection->cstate[NOW] >= C_CONNECTED &&
		    !drbd_connected(peer_device))
			drbd_record_peer_verify_alg(peer_device);
	}

	drbd_debugfs_device_add(device);
	*p_device = device;
	return NO_ERROR;

out_destroy_submitter:
	destroy_workqueue(device->submit.wq);
	device->submit.wq = NULL;
out_remove_peer_device:
	list_splice_init_rcu(&device->peer_devices, &tmp, synchronize_rcu);
	list_for_each_entry_safe(peer_device, tmp_peer_device, &tmp, peer_devices) {
		struct drbd_connection *connection = peer_device->connection;

		idr_remove(&connection->peer_devices, device->vnr);
		list_del(&peer_device->peer_devices);
		free_peer_device(peer_device);
		kref_debug_put(&connection->kref_debug, 3);
		kref_put(&connection->kref, drbd_destroy_connection);
		kref_debug_put(&device->kref_debug, 1);
	}
	idr_remove(&resource->devices, vnr);
	kref_debug_put(&device->kref_debug, 1);

out_idr_remove_minor:
	spin_lock(&drbd_devices_lock);
	idr_remove(&drbd_devices, minor);
	spin_unlock(&drbd_devices_lock);
	kref_debug_put(&device->kref_debug, 1);
out_no_minor_idr:
	if (locked)
		write_unlock_irq(&resource->state_rwlock);
	synchronize_rcu();

out_no_peer_device:
	list_for_each_entry_safe(peer_device, tmp_peer_device, &peer_devices, peer_devices) {
		list_del(&peer_device->peer_devices);
		free_peer_device(peer_device);
	}

	__free_page(device->md_io.page);
out_no_io_page:
	put_disk(disk);
out_no_disk:
	kref_put(&resource->kref, drbd_destroy_resource);
	kref_debug_put(&resource->kref_debug, 4);
		/* kref debugging wants an extra put, see has_refs() */
	kref_debug_put(&device->kref_debug, 4);
	kref_debug_destroy(&device->kref_debug);
	kfree(device);
	return err;
}

/*
 * The peer device is about to be freed. Shut its timers down so that a late
 * mod_timer(), e.g. from drbd_start_resync(), cannot arm them again.
 */
static void drbd_shutdown_peer_device_timers(struct drbd_peer_device *peer_device)
{
	timer_shutdown_sync(&peer_device->start_resync_timer);
	timer_shutdown_sync(&peer_device->wf_bitmap_t_timer);
	timer_shutdown_sync(&peer_device->resync_timer);
}

/**
 * drbd_unregister_device()  -  make a device "invisible"
 * @device: DRBD device to unregister
 *
 * Remove the device from the drbd object model and unregister it in the
 * kernel.  Keep reference counts on device->kref; they are dropped in
 * drbd_reclaim_device().
 */
void drbd_unregister_device(struct drbd_device *device)
{
	struct drbd_resource *resource = device->resource;
	struct drbd_connection *connection;
	struct drbd_peer_device *peer_device;

	write_lock_irq(&resource->state_rwlock);
	for_each_connection(connection, resource) {
		idr_remove(&connection->peer_devices, device->vnr);
	}
	idr_remove(&resource->devices, device->vnr);
	spin_lock(&drbd_devices_lock);
	idr_remove(&drbd_devices, device->minor);
	spin_unlock(&drbd_devices_lock);
	write_unlock_irq(&resource->state_rwlock);

	for_each_peer_device(peer_device, device)
		drbd_debugfs_peer_device_cleanup(peer_device);
	drbd_debugfs_device_cleanup(device);
	del_gendisk(device->vdisk);

	destroy_workqueue(device->submit_conflict.wq);
	device->submit_conflict.wq = NULL;
	destroy_workqueue(device->submit.wq);
	device->submit.wq = NULL;
	timer_shutdown_sync(&device->request_timer);
	for_each_peer_device(peer_device, device)
		drbd_shutdown_peer_device_timers(peer_device);
}

void drbd_reclaim_device(struct rcu_head *rp)
{
	struct drbd_device *device = container_of(rp, struct drbd_device, rcu);
	struct drbd_peer_device *peer_device;
	int i;

	for_each_peer_device(peer_device, device) {
		kref_debug_put(&device->kref_debug, 1);
		kref_put(&device->kref, drbd_destroy_device);
	}

	for (i = 0; i < 3; i++) {
		kref_debug_put(&device->kref_debug, 1);
		kref_put(&device->kref, drbd_destroy_device);
	}
}

static void shutdown_connect_timer(struct drbd_connection *connection)
{
	if (timer_shutdown_sync(&connection->connect_timer)) {
		kref_debug_put(&connection->kref_debug, 11);
		kref_put(&connection->kref, drbd_destroy_connection);
	}
}

void del_connect_timer(struct drbd_connection *connection)
{
	if (timer_delete_sync(&connection->connect_timer)) {
		kref_debug_put(&connection->kref_debug, 11);
		kref_put(&connection->kref, drbd_destroy_connection);
	}
}

/**
 * drbd_unregister_connection()  -  make a connection "invisible"
 * @connection: DRBD connection to unregister
 *
 * Remove the connection from the drbd object model.  Keep reference counts on
 * connection->kref; they are dropped in drbd_reclaim_connection().
 */
void drbd_unregister_connection(struct drbd_connection *connection)
{
	struct drbd_resource *resource = connection->resource;
	struct drbd_peer_device *peer_device;
	int vnr, rr;

	idr_for_each_entry(&connection->peer_devices, peer_device, vnr)
		drbd_debugfs_peer_device_cleanup(peer_device);

	write_lock_irq(&resource->state_rwlock);
	set_bit(C_UNREGISTERED, &connection->flags);
	smp_wmb();
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr)
		list_del_rcu(&peer_device->peer_devices);
	list_del_rcu(&connection->connections);
	write_unlock_irq(&resource->state_rwlock);

	drbd_debugfs_connection_cleanup(connection);

	shutdown_connect_timer(connection);
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr)
		drbd_shutdown_peer_device_timers(peer_device);

	rr = drbd_free_peer_reqs(connection, &connection->done_ee);
	if (rr)
		drbd_err(connection, "%d EEs in done list found!\n", rr);

	drbd_transport_shutdown(connection, DESTROY_TRANSPORT);
	drbd_put_send_buffers(connection);
	conn_free_crypto(connection);
}

void drbd_reclaim_connection(struct rcu_head *rp)
{
	struct drbd_connection *connection =
		container_of(rp, struct drbd_connection, rcu);
	struct drbd_peer_device *peer_device;
	int vnr;

	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		kref_debug_put(&connection->kref_debug, 3);
		kref_put(&connection->kref, drbd_destroy_connection);
	}
	kref_debug_put(&connection->kref_debug, 10);
	kref_put(&connection->kref, drbd_destroy_connection);
}

void drbd_reclaim_path(struct rcu_head *rp)
{
	struct drbd_path *path = container_of(rp, struct drbd_path, rcu);

	INIT_LIST_HEAD(&path->list);
	kref_put(&path->kref, drbd_destroy_path);
}

static int __init drbd_init(void)
{
	int err;

	initialize_kref_debugging();

	if (drbd_minor_count < DRBD_MINOR_COUNT_MIN
	||  drbd_minor_count > DRBD_MINOR_COUNT_MAX) {
		pr_err("invalid minor_count (%d)\n", drbd_minor_count);
#ifdef MODULE
		return -EINVAL;
#else
		drbd_minor_count = DRBD_MINOR_COUNT_DEF;
#endif
	}

	err = register_blkdev(DRBD_MAJOR, "drbd");
	if (err) {
		pr_err("unable to register block device major %d\n",
		       DRBD_MAJOR);
		return err;
	}

	/*
	 * allocate all necessary structs
	 */
	drbd_proc = NULL; /* play safe for drbd_cleanup */
	idr_init(&drbd_devices);

	err = register_pernet_device(&drbd_pernet_ops);
	if (err) {
		pr_err("unable to register net namespace handlers\n");
		goto fail;
	}

	err = drbd_nl_legacy_init();
	if (err) {
		pr_err("unable to register generic netlink family\n");
		goto fail;
	}

	err = drbd_nl_drbd2_init();
	if (err) {
		pr_err("unable to register the drbd2 generic netlink family\n");
		goto fail;
	}

	err = -ENOMEM;
	ping_ack_sender = alloc_workqueue("drbd_pas",
			WQ_UNBOUND | WQ_MEM_RECLAIM | WQ_HIGHPRI, 0);
	if (!ping_ack_sender)
		goto fail;

	err = drbd_create_mempools();
	if (err)
		goto fail;

	err = -ENOMEM;
	drbd_proc = proc_create_single("drbd", S_IFREG | 0444, NULL,
			drbd_seq_show);

	if (!drbd_proc)	{
		pr_err("unable to register proc file\n");
		goto fail;
	}

	retry.wq = create_singlethread_workqueue("drbd-reissue");
	if (!retry.wq) {
		pr_err("unable to create retry workqueue\n");
		goto fail;
	}
	INIT_WORK(&retry.worker, do_retry);
	spin_lock_init(&retry.lock);
	INIT_LIST_HEAD(&retry.writes);

	drbd_debugfs_init();

	pr_info("initialized. "
	       "Version: " REL_VERSION " (api:%d/proto:%d-%d)\n",
	       DRBD_FAMILY_VERSION, PRO_VERSION_MIN, PRO_VERSION_MAX);
	pr_info("%s\n", drbd_buildtag());
#if defined(CONFIG_DRBD_COMPAT_84) && !defined(DRBD_NL_FAMILY_V2)
	pr_info("serving the DRBD 8.4 netlink API, advertised as version " DRBD_PROC_VERSION "\n");
#endif
	pr_info("registered as block device major %d\n", DRBD_MAJOR);

#ifdef CONFIG_DRBD_COMPAT_84
	atomic_set(&nr_drbd8_devices, 0);
#endif

	return 0; /* Success! */

fail:
	drbd_cleanup();
	if (err == -ENOMEM)
		pr_err("ran out of memory\n");
	else
		pr_err("initialization failure\n");
	return err;
}

/* meta data management */

static
void drbd_md_encode_9(struct drbd_device *device, struct meta_data_on_disk_9 *buffer)
{
	int i;

	buffer->effective_size = cpu_to_be64(device->ldev->md.effective_size);
	buffer->current_uuid = cpu_to_be64(device->ldev->md.current_uuid);
	buffer->members = cpu_to_be64(device->ldev->md.members);
	buffer->features = cpu_to_be64(DRBD_MD_FEATURES);
	buffer->flags = cpu_to_be32(device->ldev->md.flags);
	buffer->magic = cpu_to_be32(DRBD_MD_MAGIC_09);

	buffer->md_size_sect  = cpu_to_be32(device->ldev->md.md_size_sect);
	buffer->al_offset     = cpu_to_be32(device->ldev->md.al_offset);
	buffer->al_nr_extents = cpu_to_be32(device->act_log->nr_elements);
	buffer->bm_bytes_per_bit = cpu_to_be32(device->ldev->md.bm_block_size);
	buffer->device_uuid = cpu_to_be64(device->ldev->md.device_uuid);

	buffer->bm_offset = cpu_to_be32(device->ldev->md.bm_offset);
	buffer->la_peer_max_bio_size = cpu_to_be32(device->device_conf.max_bio_size);
	buffer->bm_max_peers = cpu_to_be32(device->ldev->md.max_peers);
	buffer->node_id = cpu_to_be32(device->ldev->md.node_id);
	for (i = 0; i < DRBD_NODE_ID_MAX; i++) {
		struct drbd_peer_md *peer_md = &device->ldev->md.peers[i];

		buffer->peers[i].bitmap_uuid = cpu_to_be64(peer_md->bitmap_uuid);
		buffer->peers[i].bitmap_dagtag = cpu_to_be64(peer_md->bitmap_dagtag);
		buffer->peers[i].flags = cpu_to_be32(peer_md->flags & ~MDF_HAVE_BITMAP);
		buffer->peers[i].bitmap_index = cpu_to_be32(peer_md->bitmap_index);
	}
	BUILD_BUG_ON(ARRAY_SIZE(device->ldev->md.history_uuids) != ARRAY_SIZE(buffer->history_uuids));
	for (i = 0; i < ARRAY_SIZE(buffer->history_uuids); i++)
		buffer->history_uuids[i] = cpu_to_be64(device->ldev->md.history_uuids[i]);

	buffer->al_stripes = cpu_to_be32(device->ldev->md.al_stripes);
	buffer->al_stripe_size_4k = cpu_to_be32(device->ldev->md.al_stripe_size_4k);
	buffer->history_ordered = cpu_to_be32(device->ldev->md.history_ordered);

	buffer->cbt_bookmark.id = cpu_to_be64(device->ldev->md.cbt.id);
	buffer->cbt_bookmark.bitmap_uuid = cpu_to_be64(device->ldev->md.cbt.bitmap_uuid);
	buffer->cbt_bookmark.bitmap_dagtag = cpu_to_be64(device->ldev->md.cbt.bitmap_dagtag);
	buffer->cbt_bookmark.since = cpu_to_be64(device->ldev->md.cbt.since);
	buffer->cbt_bookmark.flags = cpu_to_be32(device->ldev->md.cbt.flags);
	buffer->cbt_bookmark.bitmap_index = cpu_to_be32(device->ldev->md.cbt.bitmap_index);

	if (device->bitmap == NULL)
		for (i = 0; i < DRBD_PEERS_MAX; i++)
			buffer->peers[i].flags |= cpu_to_be32(MDF_PEER_FULL_SYNC);
}

static void drbd_md_encode(struct drbd_device *device, void *buffer)
{
	if (test_bit(LEGACY_84_MD, &device->flags))
		drbd_md_encode_84(device, buffer);
	else
		drbd_md_encode_9(device, buffer);
}

int drbd_md_write(struct drbd_device *device, struct meta_data_on_disk_9 *buffer)
{
	sector_t sector;
	int err;

	memset(buffer, 0, sizeof(*buffer));

	drbd_md_encode(device, buffer);

	if (drbd_md_dax_active(device->ldev)) {
		struct meta_data_on_disk_9 *md_on_pmem = drbd_dax_md_addr(device->ldev);

		/* Copy the encoded super block, rather than encoding into
		 * persistent memory directly. That way the reserved fields are
		 * zeroed here as well, so that a field which a later version
		 * places there is cleared by this version. Copying also leaves
		 * every byte at either its old or its new value, whereas
		 * zeroing in place would make the meta data unreadable should a
		 * crash hit that window.
		 */
		memcpy(md_on_pmem, buffer, sizeof(*buffer));
		arch_wb_cache_pmem(md_on_pmem, sizeof(*buffer));
		return 0;
	}

	D_ASSERT(device, drbd_md_ss(device->ldev) == device->ldev->md.md_offset);
	sector = device->ldev->md.md_offset;

	err = drbd_md_sync_page_io(device, device->ldev, sector, REQ_OP_WRITE);
	if (err) {
		drbd_err(device, "meta data update failed!\n");
		drbd_handle_io_error(device, DRBD_META_IO_ERROR);
	}

	return err;
}

/**
 * __drbd_md_sync() - Writes the meta data super block (conditionally) if the MD_DIRTY flag bit is set
 * @device:	DRBD device.
 * @maybe:	meta data may in fact be "clean", the actual write may be skipped.
 */
static int __drbd_md_sync(struct drbd_device *device, bool maybe)
{
	struct meta_data_on_disk_9 *buffer;
	int err = -EIO;

	/* Don't accidentally change the DRBD meta data layout. */
	BUILD_BUG_ON(DRBD_PEERS_MAX != 32);
	BUILD_BUG_ON(HISTORY_UUIDS != 32);
	BUILD_BUG_ON(sizeof(struct meta_data_on_disk_9) != 4096);

	if (!get_ldev_if_state(device, D_DETACHING))
		return -EIO;

	/*
	 * A disk that failed may take this write or not, by chance. Keep the
	 * last superblock it did take rather than let that chance decide.
	 */
	if (device->disk_state[NOW] == D_FAILED ||
	    (device->disk_state[NOW] == D_DETACHING &&
	     test_bit(FORCE_DETACH, &device->flags))) {
		timer_delete(&device->md_sync_timer);
		goto out;
	}

	buffer = drbd_md_get_buffer(device, __func__);
	if (!buffer)
		goto out;

	timer_delete(&device->md_sync_timer);
	/* timer may be rearmed by drbd_md_mark_dirty() now. */

	if (test_and_clear_bit(MD_DIRTY, &device->flags) || !maybe) {
		err = drbd_md_write(device, buffer);
		if (err)
			set_bit(MD_DIRTY, &device->flags);
	}

	drbd_md_put_buffer(device);
out:
	put_ldev(device);

	return err;
}

int drbd_md_sync(struct drbd_device *device)
{
	return __drbd_md_sync(device, false);
}

int drbd_md_sync_if_dirty(struct drbd_device *device)
{
	return __drbd_md_sync(device, true);
}

/**
 * drbd_md_mark_dirty() - Mark meta data super block as dirty
 * @device:	DRBD device.
 *
 * Call this function if you change anything that should be written to
 * the meta-data super block. This function sets MD_DIRTY, and starts a
 * timer that ensures that within five seconds you have to call drbd_md_sync().
 */
void drbd_md_mark_dirty(struct drbd_device *device)
{
	if (!test_and_set_bit(MD_DIRTY, &device->flags))
		mod_timer(&device->md_sync_timer, jiffies + 5*HZ);
}

static bool uuid_in_history(struct drbd_md *md, u64 uuid)
{
	int i;

	uuid &= ~UUID_PRIMARY;
	for (i = 0; uuid && i < ARRAY_SIZE(md->history_uuids); i++)
		if (md->history_uuids[i] == uuid)
			return true;
	return false;
}

/* Insert val at position pos unless it is in the history already */
static bool __insert_history(struct drbd_md *md, u64 val, int pos)
{
	int i;

	if (val == UUID_JUST_CREATED || val == 0)
		return false;

	val &= ~UUID_PRIMARY;

	if (val == (md->current_uuid & ~UUID_PRIMARY) || uuid_in_history(md, val))
		return false;

	if (pos >= ARRAY_SIZE(md->history_uuids))
		return false;

	for (i = ARRAY_SIZE(md->history_uuids) - 1; i > pos; i--)
		md->history_uuids[i] = md->history_uuids[i - 1];
	md->history_uuids[pos] = val;
	return true;
}

static bool __push_history(struct drbd_md *md, u64 val)
{
	return __insert_history(md, val, 0);
}

/* For a UUID that is not a current UUID this node left: keep it findable,
 * behind the ordered entries; with all entries ordered, there is no room.
 */
static void inject_history(struct drbd_md *md, u64 val)
{
	__insert_history(md, val, md->history_ordered);
}

/* An entry added at the front other than the current UUID this node just
 * left is out of order.
 */
static void _drbd_uuid_push_history(struct drbd_device *device, u64 val)
{
	struct drbd_md *md = &device->ldev->md;

	if (__push_history(md, val))
		md->history_ordered = 0;
}

/* Push the current UUID this node just left. Returns whether it added an entry. */
static bool retire_to_history(struct drbd_md *md, u64 old)
{
	bool pushed;

	if (old == UUID_JUST_CREATED || (old & ~UUID_PRIMARY) == 0 ||
	    (old & ~UUID_PRIMARY) == (md->current_uuid & ~UUID_PRIMARY))
		return false;

	pushed = __push_history(md, old);
	/* An entry that exists keeps its position, and that is not the newest */
	md->history_ordered = pushed ?
		min_t(u32, md->history_ordered + 1, ARRAY_SIZE(md->history_uuids)) : 0;
	return pushed;
}

static u64 drbd_uuid_drop_newest_history(struct drbd_md *md)
{
	u64 first_history_uuid;
	int i;

	first_history_uuid = md->history_uuids[0];
	for (i = 0; i < ARRAY_SIZE(md->history_uuids) - 1; i++)
		md->history_uuids[i] = md->history_uuids[i + 1];
	md->history_uuids[i] = 0;
	md->history_ordered = 0;

	return first_history_uuid;
}

u64 _drbd_uuid_pull_history(struct drbd_peer_device *peer_device)
{
	return drbd_uuid_drop_newest_history(&peer_device->device->ldev->md);
}

static int retired_uuid_pos(struct drbd_md *md, u64 uuid)
{
	int i;

	for (i = 0; i < md->retired_count; i++)
		if ((md->retired_uuids[i] & ~UUID_PRIMARY) == (uuid & ~UUID_PRIMARY))
			return i;
	return -1;
}

/* Record the current UUID as retired, before @val replaces it */
static void retire_current_uuid(struct drbd_md *md, u64 val)
{
	u64 old = md->current_uuid;

	if ((old & ~UUID_PRIMARY) == (val & ~UUID_PRIMARY))
		return;
	/* A return to a UUID held before: the record up to here gives no order */
	if (retired_uuid_pos(md, val) != -1)
		md->retired_count = 0;
	if ((old & ~UUID_PRIMARY) == 0 || old == UUID_JUST_CREATED)
		return;
	if (md->retired_count == ARRAY_SIZE(md->retired_uuids)) {
		md->retired_count--;
		memmove(&md->retired_uuids[0], &md->retired_uuids[1],
			md->retired_count * sizeof(md->retired_uuids[0]));
	}
	md->retired_uuids[md->retired_count++] = old;
}

/* For a caller that may return to an older UUID and sets the count itself */
static void __drbd_uuid_set_current_unchecked(struct drbd_device *device, u64 val)
{
	retire_current_uuid(&device->ldev->md, val);
	drbd_md_mark_dirty(device);
	if (device->resource->role[NOW] == R_PRIMARY)
		val |= UUID_PRIMARY;
	else
		val &= ~UUID_PRIMARY;

	device->ldev->md.current_uuid = val;
	drbd_uuid_set_exposed(device, val, false);
}

static void __drbd_uuid_set_current(struct drbd_device *device, u64 val)
{
	/* Only a resync end returns to an older UUID, and it recomputes the count */
	if (!expect(device, !uuid_in_history(&device->ldev->md, val)))
		device->ldev->md.history_ordered = 0;
	__drbd_uuid_set_current_unchecked(device, val);
}

/* A peer can announce a UUID this node has left already: not an assertion,
 * but the history is then no longer in retirement order
 */
static void __drbd_uuid_set_announced(struct drbd_device *device, u64 val)
{
	if (uuid_in_history(&device->ldev->md, val))
		device->ldev->md.history_ordered = 0;
	__drbd_uuid_set_current_unchecked(device, val);
}

/* Assign a peer's bitmap UUID, with its dagtag and MDF_PEER_DIVERGENCE_BITMAP.
 * A bitmap_uuid of 0 means the bitmap is unused.
 */
void drbd_set_peer_bitmap_uuid(struct drbd_peer_md *peer_md, u64 bitmap_uuid, u64 dagtag)
{
	u64 previous = peer_md->bitmap_uuid;

	peer_md->bitmap_uuid = bitmap_uuid;
	peer_md->bitmap_dagtag = bitmap_uuid ? dagtag : 0;
	/* Mark it a divergence bitmap only when we begin tracking a fresh one
	 * (0 -> non-0).  A non-0 -> non-0 re-assignment rebases a bitmap that a
	 * resync already owns onto a new data generation; that bitmap is a
	 * convergence bitmap and its flag, cleared at resync start, must stay
	 * cleared.  This relies on a resync's bitmap UUID being non-zero
	 * throughout -- see drbd_run_resync().
	 */
	if (bitmap_uuid && !previous)
		set_bit(__MDF_PEER_DIVERGENCE_BITMAP, &peer_md->flags);
	else if (!bitmap_uuid)
		clear_bit(__MDF_PEER_DIVERGENCE_BITMAP, &peer_md->flags);
}

/**
 * drbd_day0_node_id() - Pick the day0 slot that stands for all of them
 * @md: the meta data
 * @exclude: a node id not to pick, or -1
 *
 * All day0 slots should hold the same UUID, but meta data can hold day0 slots
 * that disagree. The sender of our UUIDs advertises only one of them, so the
 * search for a bitmap to copy and forget-peer must use that same one, or the
 * two ends of a handshake decide differently.
 *
 * When they disagree, take the UUID most of them hold: disagreeing slots belong
 * to the few node ids that were used and forgotten, while the node ids never
 * used keep the day0 UUID. Between UUIDs held by equally many slots, take the
 * one set at the lower dagtag, the older one.
 *
 * Returns the node id of a day0 slot holding that UUID, else of one with
 * bitmap UUID 0, else -1.
 */
int drbd_day0_node_id(struct drbd_md *md, int exclude)
{
	int node_id, other, best = -1, best_count = 0, unset = -1;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		u64 uuid = md->peers[node_id].bitmap_uuid & ~UUID_PRIMARY;
		int count = 0;

		if (node_id == exclude || !drbd_is_day0_slot(md, node_id))
			continue;
		if (!uuid) {
			if (unset == -1)
				unset = node_id;
			continue;
		}
		for (other = 0; other < DRBD_NODE_ID_MAX; other++) {
			if (drbd_is_day0_slot(md, other) &&
			    (md->peers[other].bitmap_uuid & ~UUID_PRIMARY) == uuid)
				count++;
		}
		if (best == -1 || count > best_count ||
		    (count == best_count &&
		     md->peers[node_id].bitmap_dagtag < md->peers[best].bitmap_dagtag)) {
			best = node_id;
			best_count = count;
		}
	}
	return best != -1 ? best : unset;
}

void __drbd_uuid_set_bitmap(struct drbd_peer_device *peer_device, u64 val)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_peer_md *peer_md = &device->ldev->md.peers[peer_device->node_id];

	drbd_md_mark_dirty(device);
	drbd_set_peer_bitmap_uuid(peer_md, val, device->resource->dagtag_sector);
}

void _drbd_uuid_set_current(struct drbd_device *device, u64 val)
{
	unsigned long flags;

	spin_lock_irqsave(&device->ldev->md.uuid_lock, flags);
	__drbd_uuid_set_current(device, val);
	spin_unlock_irqrestore(&device->ldev->md.uuid_lock, flags);
}

void _drbd_uuid_set_bitmap(struct drbd_peer_device *peer_device, u64 val)
{
	struct drbd_device *device = peer_device->device;
	unsigned long flags;

	down_write(&device->uuid_sem);
	spin_lock_irqsave(&device->ldev->md.uuid_lock, flags);
	__drbd_uuid_set_bitmap(peer_device, val);
	spin_unlock_irqrestore(&device->ldev->md.uuid_lock, flags);
	up_write(&device->uuid_sem);
}

/* call holding down_write(uuid_sem) */
void drbd_uuid_set_bitmap(struct drbd_peer_device *peer_device, u64 uuid)
{
	struct drbd_device *device = peer_device->device;
	unsigned long flags;

	spin_lock_irqsave(&device->ldev->md.uuid_lock, flags);
	__drbd_uuid_set_bitmap(peer_device, uuid);
	spin_unlock_irqrestore(&device->ldev->md.uuid_lock, flags);
}

/**
 * drbd_uuid_is_day0() - Check if device is in "day0" UUID state
 * @device: DRBD device (caller must hold ldev reference)
 *
 * Returns true if the current UUID appears to be a "day0" UUID:
 * a real UUID value was set (e.g. by linstor during create-md),
 * but no UUID rotation has ever happened (all history and bitmap
 * UUIDs are still zero).
 *
 * The same notion of day0 as a day0 peer slot (see struct drbd_peer_md), seen
 * differently: here, the local current UUID is still day0; there, a bitmap
 * tracks divergence since day0.
 */
bool drbd_uuid_is_day0(struct drbd_device *device)
{
	struct drbd_md *md = &device->ldev->md;
	int i;

	if ((md->current_uuid & ~UUID_PRIMARY) == UUID_JUST_CREATED ||
	    md->current_uuid == 0)
		return false;

	for (i = 0; i < ARRAY_SIZE(md->history_uuids); i++)
		if (md->history_uuids[i])
			return false;

	for (i = 0; i < DRBD_NODE_ID_MAX; i++) {
		if (i == md->node_id)
			continue;
		if (md->peers[i].bitmap_uuid)
			return false;
	}

	return true;
}

static u64 rotate_current_into_bitmap(struct drbd_device *device, u64 weak_nodes, u64 dagtag)
{
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	struct drbd_peer_device *peer_device;
	int node_id;
	u64 bm_uuid, prev_c_uuid;
	u64 node_mask = 0;  /* bit mask of node-ids processed */
	u64 slot_mask = 0;  /* bit mask of on-disk bitmap slots processed */
	/* return value, bit mask of node-ids for which we
	 * actually set a new bitmap uuid */
	u64 got_new_bitmap_uuid = 0;

	if (device->ldev->md.current_uuid != UUID_JUST_CREATED) {
		prev_c_uuid = device->ldev->md.current_uuid;
	} else {
		prev_c_uuid = get_random_u64();
		drbd_info(device, "Bitmap UUID for initial resync: %016llX\n",
			  (unsigned long long)prev_c_uuid);
	}

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		enum drbd_disk_state pdsk;

		node_id = peer_device->node_id;
		node_mask |= NODE_MASK(node_id);
		if (peer_device->bitmap_index != -1)
			__set_bit(peer_device->bitmap_index, (unsigned long *)&slot_mask);
		bm_uuid = peer_md[node_id].bitmap_uuid;
		if (bm_uuid && bm_uuid != prev_c_uuid)
			continue;

		/* Defensive: a sync source's bitmap is a convergence bitmap, so
		 * never establish a divergence bitmap on it.
		 */
		if (bm_uuid == 0 && is_sync_source_state(peer_device, NOW))
			continue;

		pdsk = peer_device->disk_state[NOW];

		/* Create a new current UUID for a peer that is diskless but usually has a backing disk.
		 * Do not create a new current UUID for a CONNECTED intentional diskless peer.
		 * Create one for an intentional diskless peer that is currently away. */
		if (pdsk == D_DISKLESS && !test_bit(__MDF_HAVE_BITMAP, &peer_md[node_id].flags))
			continue;

		if ((pdsk <= D_UNKNOWN && pdsk != D_NEGOTIATING) ||
		    (NODE_MASK(node_id) & weak_nodes)) {
			drbd_set_peer_bitmap_uuid(&peer_md[node_id], prev_c_uuid, dagtag);
			drbd_md_mark_dirty(device);
			got_new_bitmap_uuid |= NODE_MASK(node_id);
		}
	}
	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		int slot_nr;

		if (node_id == device->ldev->md.node_id)
			continue;
		if (node_mask & NODE_MASK(node_id))
			continue;
		slot_nr = peer_md[node_id].bitmap_index;
		if (slot_nr != -1) {
			if (test_bit(slot_nr, (unsigned long *)&slot_mask))
				continue;
			__set_bit(slot_nr, (unsigned long *)&slot_mask);
		}
		bm_uuid = peer_md[node_id].bitmap_uuid;
		if (bm_uuid && bm_uuid != prev_c_uuid)
			continue;
		if (slot_nr == -1) {
			slot_nr = find_first_zero_bit((unsigned long *)&slot_mask, sizeof(slot_mask) * BITS_PER_BYTE);
			__set_bit(slot_nr, (unsigned long *)&slot_mask);
			/* A slot without a bitmap needs no divergence flag, and a
			 * day0 slot must keep flags == 0.
			 */
			peer_md[node_id].bitmap_uuid = prev_c_uuid;
			peer_md[node_id].bitmap_dagtag = dagtag;
		} else {
			drbd_set_peer_bitmap_uuid(&peer_md[node_id], prev_c_uuid, dagtag);
		}
		drbd_md_mark_dirty(device);
		/* count, but only if that bitmap index exists. */
		if (slot_nr < device->ldev->md.max_peers)
			got_new_bitmap_uuid |= NODE_MASK(node_id);
	}
	rcu_read_unlock();

	return got_new_bitmap_uuid;
}

static u64 initial_resync_nodes(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	u64 nodes = 0;

	for_each_peer_device(peer_device, device) {
		if (peer_device->disk_state[NOW] == D_INCONSISTENT &&
		    peer_device->repl_state[NOW] == L_ESTABLISHED)
			nodes |= NODE_MASK(peer_device->node_id);
	}

	return nodes;
}

u64 drbd_weak_nodes_device(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	u64 not_weak = 0;

	if (device->disk_state[NOW] == D_UP_TO_DATE)
		not_weak = NODE_MASK(device->resource->res_opts.node_id);

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		enum drbd_disk_state pdsk = peer_device->disk_state[NOW];

		if (!(pdsk <= D_FAILED || pdsk == D_UNKNOWN || pdsk == D_OUTDATED))
			not_weak |= NODE_MASK(peer_device->node_id);

	}
	rcu_read_unlock();

	return ~not_weak;
}


static enum drbd_mint_outcome __new_current_uuid_prepare(struct drbd_device *device, bool forced,
							  bool by_user)
{
	u64 got_new_bitmap_uuid, val, old_current_uuid;
	bool day0, pushed;
	u32 history_ordered;
	int err;

	spin_lock_irq(&device->ldev->md.uuid_lock);
	day0 = drbd_uuid_is_day0(device);
	got_new_bitmap_uuid = rotate_current_into_bitmap(device,
					forced ? initial_resync_nodes(device) : 0,
					device->resource->dagtag_sector);

	/* No slot to rotate the current UUID into, and not the first bump:
	 * every absent peer already sees a current UUID it does not have, so
	 * the divergence is recorded and a further one records nothing.
	 */
	if (!got_new_bitmap_uuid && !day0 && !by_user) {
		spin_unlock_irq(&device->ldev->md.uuid_lock);
		return MINT_UNNECESSARY;
	}

	old_current_uuid = device->ldev->md.current_uuid;
	val = get_random_u64();
	history_ordered = device->ldev->md.history_ordered;
	__drbd_uuid_set_current(device, val);
	pushed = retire_to_history(&device->ldev->md, old_current_uuid);
	spin_unlock_irq(&device->ldev->md.uuid_lock);

	/* get it to stable storage _now_ */
	err = drbd_md_sync(device);
	if (err) {
		spin_lock_irq(&device->ldev->md.uuid_lock);
		if (pushed)
			drbd_uuid_drop_newest_history(&device->ldev->md);
		__drbd_uuid_set_current_unchecked(device, old_current_uuid);
		device->ldev->md.history_ordered = history_ordered;
		spin_unlock_irq(&device->ldev->md.uuid_lock);
		return MINT_FAILED;
	}

	return MINT_MINTED;
}

static void __new_current_uuid_info(struct drbd_device *device, u64 weak_nodes)
{
	drbd_info(device, "new current UUID: %016llX weak: %016llX\n",
		  device->ldev->md.current_uuid, weak_nodes);
}

static void __new_current_uuid_send(struct drbd_device *device, u64 weak_nodes, bool forced)
{
	struct drbd_peer_device *peer_device;
	u64 im;

	for_each_peer_device_ref(peer_device, im, device) {
		if (peer_device->repl_state[NOW] >= L_ESTABLISHED)
			drbd_send_uuids(peer_device, forced ? 0 : UUID_FLAG_NEW_DATAGEN, weak_nodes);
	}
}

static enum drbd_mint_outcome __drbd_uuid_new_current_send(struct drbd_device *device, bool forced)
{
	enum drbd_mint_outcome outcome;
	u64 weak_nodes;

	down_write(&device->uuid_sem);
	outcome = __new_current_uuid_prepare(device, forced, false);
	if (outcome != MINT_MINTED) {
		up_write(&device->uuid_sem);
		return outcome;
	}
	downgrade_write(&device->uuid_sem);
	/* New data generation: separate pre- and post-bump writes into distinct
	 * write epochs (see the diskless path in drbd_uuid_new_current).
	 */
	start_new_tl_epoch(device->resource);
	weak_nodes = drbd_weak_nodes_device(device);
	__new_current_uuid_info(device, weak_nodes);
	__new_current_uuid_send(device, weak_nodes, forced);
	up_read(&device->uuid_sem);

	return MINT_MINTED;
}

static void __drbd_uuid_new_current_holding_uuid_sem(struct drbd_device *device)
{
	u64 weak_nodes;

	if (__new_current_uuid_prepare(device, false, true) != MINT_MINTED)
		return;
	weak_nodes = drbd_weak_nodes_device(device);
	__new_current_uuid_info(device, weak_nodes);
}

static bool peer_can_fill_a_bitmap_slot(struct drbd_peer_device *peer_device,
					bool intentional_diskless)
{
	struct drbd_device *device = peer_device->device;
	const int my_node_id = device->resource->res_opts.node_id;
	int node_id;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_device *p2;

		if (node_id == peer_device->node_id)
			continue;
		if (peer_device->bitmap_uuids[node_id] != 0)
			continue;
		/* bitmap_uuids[my_node_id] is the peer's record of *us*, from the
		 * handshake.  When intentionally diskless (bitmap=no) the peer
		 * never rotates into it, so it is perpetually zero and never
		 * fillable -- skip it.  A detached (bitmap=yes) primary keeps
		 * MDF_HAVE_BITMAP on the peer, so the slot self-corrects after a
		 * bump and a zero there is a real signal of divergence to resync
		 * on reattach -- do not skip it.
		 */
		if (node_id == my_node_id && intentional_diskless)
			continue;
		p2 = peer_device_by_node_id(device, node_id);
		/* Diskless peers (bitmap=no) have no bitmap slot tracking
		 * changes; rotate_current_into_bitmap() skips them.
		 */
		if (p2 && !want_bitmap(p2))
			continue;
		return true;
	}

	return false;
}

/* For an intentionally-diskless primary (bitmap=no): returns true if the peer
 * reports no prior bump -- i.e. the very first write session, or a prior
 * bump's entries have since been cleared by resync -- so a new generation must
 * be signalled.  We scan peer_device->bitmap_uuids[n], the connected peer's
 * peer_md[n].bitmap_uuid from the handshake; holding no disk, that is all we
 * have.
 *
 * The peer's record of *us* (bitmap_uuids[my_node_id]) is useless here: the
 * peer has no MDF_HAVE_BITMAP for us, so it is perpetually zero and the slot
 * scan in peer_can_fill_a_bitmap_slot() skips it, missing the first-write /
 * 2-node case.  (A merely-detached primary keeps MDF_HAVE_BITMAP on the peer,
 * so that slot self-corrects and the slot scan handles it without this helper.)
 * We instead detect prior bumps through THIRD PARTY configured peers
 * (n != my_node_id, n != peer_device->node_id): rotate_current_into_bitmap()
 * on the receiving peer records the old current UUID in each absent or weak
 * peer's slot.
 *
 * Once such entries are present this returns false, and the bump path calls
 * a_lost_peer_is_on_same_cur_uuid() to handle an absent peer's current UUID
 * being lost after a restart.
 */
static bool diskless_primary_needs_uuid_bump(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	const int my_node_id = device->resource->res_opts.node_id;
	int n;

	for (n = 0; n < DRBD_NODE_ID_MAX; n++) {
		struct drbd_peer_device *pn;

		if (n == peer_device->node_id || n == my_node_id)
			continue;
		/* Skip peer_md entries for node IDs not in the current cluster
		 * configuration.  When a peer is removed from a cluster its
		 * peer_md[n].bitmap_uuid on remaining nodes is preserved for
		 * potential re-join, so a non-zero entry there records a bump
		 * from when that peer was still a member -- not evidence that a
		 * bump is needed now.
		 */
		pn = peer_device_by_node_id(device, n);
		if (!pn)
			continue;
		/* A bitmap_uuid of (u64)-1 is a sentinel emitted by
		 * drbd_bitmap_uuid_for_node() when peer_md[n].bitmap_uuid is
		 * physically zero but we are currently a sync target from that
		 * peer at a different generation.  It is not evidence of a prior
		 * UUID bump.
		 */
		if (peer_device->bitmap_uuids[n] != (u64)-1 &&
		    peer_device->bitmap_uuids[n] != 0)
			return false;
	}
	return true;
}

static bool diskfull_peers_need_new_cur_uuid(struct drbd_device *device)
{
	const bool intentional_diskless = device->device_conf.intentional_diskless;
	struct drbd_peer_device *peer_device;
	bool rv = false;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		/* In protocol < 110 (DRBD 8, strictly two peers), the primary
		 * does not generate or send a new current UUID.  Instead the
		 * secondary detects the new primary session and creates the UUID
		 * on its own side.  Nothing for us to do here.
		 */
		if (peer_device->connection->agreed_pro_version < 110)
			continue;

		/* Only an up-to-date peer persists a new current uuid! */
		if (peer_device->disk_state[NOW] < D_UP_TO_DATE)
			continue;

		/* peer_can_fill_a_bitmap_slot() scans the connected peer's
		 * bitmap_uuid records (from the handshake, not our own metadata):
		 * a zero slot for a configured bitmap peer means that peer is on
		 * our generation and a bump marks a new divergence.  Authoritative
		 * even for a diskless primary -- it catches a peer an absent third
		 * party resynced to our generation behind our back, which our own
		 * UUID memory misses.  A detached primary stays bitmap=yes, so the
		 * peer's record of us self-corrects after a bump and the scan
		 * decides on its own.
		 *
		 * An intentionally-diskless primary is bitmap=no: the peer's
		 * record of us stays zero and is skipped, so the scan misses the
		 * first-write / 2-node case; diskless_primary_needs_uuid_bump()
		 * covers that from third-party slots instead.
		 */
		if (peer_can_fill_a_bitmap_slot(peer_device, intentional_diskless) ||
		    (intentional_diskless && diskless_primary_needs_uuid_bump(peer_device))) {
			rv = true;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

static bool a_lost_peer_is_on_same_cur_uuid(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool rv = false;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		enum drbd_disk_state pdsk = peer_device->disk_state[NOW];
		enum drbd_repl_state repl = peer_device->repl_state[NOW];

		/* We don't need to create a new data generation for a directly connected peer */
		if (repl >= L_ESTABLISHED ||
		    pdsk < D_INCONSISTENT || pdsk > D_UNKNOWN)
			continue;

		/* Or if UUID_FLAG_SYNC_TARGET is set */
		if (peer_device->uuid_flags & UUID_FLAG_SYNC_TARGET)
			continue;

		/* If the peer is unreachable and we know it was at the same data
		 * generation, we must bump so it can detect the divergence on
		 * reconnect.
		 *
		 * If current_uuid is zero, we have no memory of the peer's current
		 * UUID (e.g. after a restart).  The peer may have caught up to our
		 * current generation in the interim -- for example, it reconnected
		 * after a prior bump, synced, then disconnected again before we
		 * restarted.  Without a bump, that peer would see no UUID divergence
		 * on reconnect: a suspended primary resumes into a split-brain, a
		 * secondary skips the resync its diverged data requires.
		 * Bump conservatively.
		 */
		if (((device->exposed_data_uuid & ~UUID_PRIMARY) ==
		     (peer_device->current_uuid & ~UUID_PRIMARY)) ||
		     peer_device->current_uuid == 0) {
			rv = true;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

/**
 * drbd_uuid_new_current() - Creates a new current UUID
 * @device:	DRBD device.
 * @forced:	Force UUID creation
 *
 * For a diskful device, rotates the old current UUID into peer_md[n].bitmap_uuid
 * for every absent or weak peer, generates a fresh current UUID, persists it,
 * and notifies connected peers via P_UUIDS110.  Causes an incremental resync
 * on reconnect for peers that missed writes.
 *
 * For a diskless device, generates a fresh exposed_data_uuid and sends
 * P_CURRENT_UUID to connected peers if a bump is warranted.  The decision
 * is made by two complementary helpers:
 *
 *   diskfull_peers_need_new_cur_uuid(): bump if a connected diskful peer's
 *     metadata shows that some peer still sits on our generation.
 *
 *   a_lost_peer_is_on_same_cur_uuid(): bump if an absent peer is, or might
 *     be, on our generation.
 *
 * Key scenarios (A = diskless primary, B = diskful secondary connected,
 *                C = third peer, UUID0/1/2 = successive current UUIDs):
 *
 * S1. 2-node (A, B), A promotes:
 *     Only the connected peer B exists -> bump.
 *
 * S2. 3-node (A, B, C diskful absent), first write:
 *     C has not recorded a bump from us, so it still sits on our generation
 *     -> bump (UUID0->UUID1).  C resyncs when it reconnects.
 *
 * S3. 3-node, second write (C still absent at UUID0):
 *     We already know C diverged on the first bump (UUID0 != UUID1) -> no
 *     bump.  C still sees UUID1 != UUID0 and resyncs on reconnect.
 *
 * S4. 3-node, A restarts, promotes (C still absent; C may be at UUID0 or UUID1):
 *     A has lost its knowledge of C's UUID across the restart -> bump.
 *     Necessary because C may have caught up to UUID1 and disconnected again
 *     before A restarted; without the bump, C at UUID1 would see no UUID
 *     divergence -- a suspended primary resumes into a split-brain, a
 *     secondary skips the resync its diverged data requires.
 *
 * S5. 3-node, C synced to UUID1 then disconnected; A still running:
 *     C is back on our current generation -> bump (UUID1->UUID2).  Without it,
 *     C at UUID1 would reconnect and see no divergence.
 *
 * S6. 4-node (A diskless primary; B, C diskful connected; D diskful absent),
 *     a third party resyncs D behind A's back:
 *     A's first write bumps to UUID1, taken by B and C; D is absent.  A resync
 *     C->D then completes out of A's sight, so D is on UUID1 but A never
 *     learned of it.  On A's next write D still sits on our generation and must
 *     be marked diverged -> bump (UUID1->UUID2).  D detects the divergence on
 *     reconnect.  A's own per-peer UUID memory cannot see a resync a third node
 *     performed on an absent peer; only the connected peers' metadata can.
 *
 * The combined behaviour for an absent peer D:
 * - First write session: bump triggered because exposed_data_uuid matches
 *   D's last-known UUID.
 * - Subsequent write sessions in the same primary up-cycle: no bump --
 *   the primary already knows D's stale UUID differs from exposed, so D
 *   will detect the change on reconnect regardless.
 * - After the primary restarts: bump again via the current_uuid == 0
 *   path, since the primary no longer has any knowledge of D's state.
 *
 * Return: what the attempt did, see enum drbd_mint_outcome.  MINT_DEFERRED and
 * MINT_FAILED are retryable and leave the obligation with the caller;
 * MINT_MINTED and MINT_UNNECESSARY meet it.  MINT_EXPOSED moved the obligation
 * to UNCONFIRMED itself, where the confirm meets it.
 */
enum drbd_mint_outcome drbd_uuid_new_current(struct drbd_device *device, bool forced)
{
	if (get_ldev_if_state(device, D_UP_TO_DATE)) {
		enum drbd_mint_outcome outcome;

		/* gen-rotate reason: per call site (promotion=OTHER, others DEGRADE).
		 * Diskful: persists md.current_uuid synchronously -> self-confirms.
		 */
		outcome = __drbd_uuid_new_current_send(device, forced);
		put_ldev(device);
		return outcome;
	}

	if (diskfull_peers_need_new_cur_uuid(device) ||
	    a_lost_peer_is_on_same_cur_uuid(device)) {
		/* gen-rotate reason: DEGRADE (diskless primary lost a diskful peer);
		 * no local disk -> not self-confirming, relies on peer acks.
		 */
		struct drbd_peer_device *peer_device;
		/* The peers will store the new current UUID... */
		u64 current_uuid, weak_nodes;

		/* At most one unconfirmed generation (and one predecessor) exists
		 * at a time.  The obligation state enforces that on its own: an
		 * event arriving while one is unconfirmed re-arms instead, and the
		 * mint executor is not dispatched from UNCONFIRMED.  A caller that
		 * mints without going through the executor still needs the decline.
		 */
		if (drbd_gen_obligation_state(device) == GEN_OBL_UNCONFIRMED)
			return MINT_DEFERRED;

		current_uuid = get_random_u64();
		if (device->resource->role[NOW] == R_PRIMARY)
			current_uuid |= UUID_PRIMARY;
		else
			current_uuid &= ~UUID_PRIMARY;

		/* A new data generation begins here: close the current write
		 * epoch so that writes issued under the old current UUID and
		 * writes issued under the new one never share an epoch.  The
		 * post-bump epoch's barrier-ack then tells us a peer actually
		 * persisted the new generation (a confirmation the diskless
		 * primary otherwise lacks).
		 */
		start_new_tl_epoch(device->resource);

		down_write(&device->uuid_sem);
		/* Keep the generation we are leaving as the predecessor, tagged with
		 * the epoch the new one begins in, so a peer that reconnects on it can
		 * be recognised and replayed forward instead of rejected.
		 */
		device->exposed_data_uuid_predecessor = device->exposed_data_uuid;
		device->exposed_gen_epoch = atomic_read(&device->resource->current_tle_nr);

		/* Publish ordering (paired with the smp_rmb() in
		 * drbd_maybe_release_rotated_gen()):
		 *
		 *     set per-peer CURRENT_UUID_UNCONFIRMED (all peers)
		 *     smp_wmb()
		 *     obligation -> UNCONFIRMED           <- the gate, last
		 *     send P_CURRENT_UUID                 <- only after the gate
		 *
		 * Marks before gate: a releaser reads gate then marks, so it
		 * cannot see the gate set with a survivor's mark already clear.
		 */
		for_each_peer_device(peer_device, device) {
			if (peer_device->repl_state[NOW] >= L_ESTABLISHED)
				set_bit(CURRENT_UUID_UNCONFIRMED, peer_device->flags);
		}
		smp_wmb(); /* marks before gate; paired with smp_rmb() in releaser */
		/* Entered from MINTING by the mint executor, from NONE or ARMED by a
		 * caller that mints the obligation itself, and from DISCHARGED when a
		 * suspended resource armed none.  Not a dispatch guard: that is the
		 * ARMED -> MINTING transition.
		 */
		drbd_gen_obligation_transition(device,
					       GEN_OBL_IN(GEN_OBL_MINTING) |
					       GEN_OBL_IN(GEN_OBL_NONE) |
					       GEN_OBL_IN(GEN_OBL_ARMED) |
					       GEN_OBL_IN(GEN_OBL_DISCHARGED),
					       GEN_OBL_UNCONFIRMED, 0, 0);
		drbd_uuid_set_exposed(device, current_uuid, false);
		downgrade_write(&device->uuid_sem);
		drbd_info(device, "sending new current UUID: %016llX\n", current_uuid);

		weak_nodes = drbd_weak_nodes_device(device);
		for_each_peer_device(peer_device, device) {
			if (peer_device->repl_state[NOW] >= L_ESTABLISHED) {
				/* Optimistically assume the peer received and persisted the
				 * new current UUID.  It stays marked unconfirmed (above): if
				 * the peer never actually got it (lost P_CURRENT_UUID, stalled
				 * backend) and later reconnects on the old generation, the
				 * handshake must trust the peer's reported UUID over this
				 * optimistic value -- otherwise the diskless primary would
				 * treat the peer as UpToDate at a generation no one persisted.
				 */
				peer_device->current_uuid = current_uuid;
				drbd_send_current_uuid(peer_device, current_uuid, weak_nodes);
			}
		}
		up_read(&device->uuid_sem);

		/* We just opened an unconfirmed data generation.  The
		 * confirm-before-complete IO hold needs no action here: it engages
		 * lazily, per write, when a write in this generation is acked while still
		 * unconfirmed (see hold_completion_for_unconfirmed_gen in drbd_req.c), and
		 * is released by the in-order barrier ack (NEW_UUID_CONFIRMED).
		 */
		return MINT_EXPOSED;
	}

	/* Without local UpToDate data the two helpers above decide, and neither
	 * found a peer that could still sit on our generation.
	 */
	return MINT_UNNECESSARY;
}

void drbd_uuid_new_current_by_user(struct drbd_device *device, bool clear_bm)
{
	struct drbd_peer_device *peer_device;
	u64 peer_mask = 0;
	int node_id;

	down_write(&device->uuid_sem);
	spin_lock_irq(&device->ldev->md.uuid_lock);
	for_each_peer_device(peer_device, device) {
		u64 bm_uuid = drbd_bitmap_uuid(peer_device);

		peer_mask |= NODE_MASK(peer_device->node_id);
		/* The kept bits cover what changed since the slot's UUID */
		if (!clear_bm && peer_device->bitmap_index != -1)
			continue;
		__drbd_uuid_set_bitmap(peer_device, 0);
		inject_history(&device->ldev->md, bm_uuid);
	}
	spin_unlock_irq(&device->ldev->md.uuid_lock);

	/* rotate_current_into_bitmap()'s second loop skips peer_md entries
	 * whose bitmap_uuid is non-zero but does not match prev_c_uuid (the
	 * "stale" case: a previous bump wrote a UUID into the slot and a
	 * subsequent bump left it unchanged).  Such a stale value can later
	 * cause a false RULE_BITMAP_SELF match in drbd_sync_handshake() --
	 * SYNC_SOURCE_USE_BITMAP against an empty bitmap -- silently skipping
	 * a resync the peer actually needs.
	 *
	 * For every node_id that is not a currently configured peer (and
	 * therefore not already handled by the loop above), apply the same
	 * treatment: keep the old UUID in the history so that reconnect
	 * handshakes can still find it, and zero the slot.  With
	 * bitmap_uuid == 0 the second loop in rotate_current_into_bitmap()
	 * treats the entry as fresh and advances it to prev_c_uuid together
	 * with all other absent peers.
	 */
	spin_lock_irq(&device->ldev->md.uuid_lock);
	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_md *pm = &device->ldev->md.peers[node_id];
		u64 bm_uuid;

		if (node_id == device->ldev->md.node_id)
			continue;
		if (peer_mask & NODE_MASK(node_id))
			continue; /* covered by for_each_peer_device above */
		bm_uuid = pm->bitmap_uuid;
		if (!bm_uuid || (!clear_bm && pm->bitmap_index != -1))
			continue;
		drbd_set_peer_bitmap_uuid(pm, 0, 0);
		drbd_md_mark_dirty(device);
		inject_history(&device->ldev->md, bm_uuid);
	}
	spin_unlock_irq(&device->ldev->md.uuid_lock);

	if (get_ldev(device)) {
		__drbd_uuid_new_current_holding_uuid_sem(device);
		put_ldev(device);
	}
	up_write(&device->uuid_sem);
}

static void drbd_propagate_uuids(struct drbd_device *device, u64 nodes)
{
	struct drbd_peer_device *peer_device;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (!(nodes & NODE_MASK(peer_device->node_id)))
			continue;

		if (peer_device->repl_state[NOW] < L_ESTABLISHED)
			continue;

		if (list_empty(&peer_device->propagate_uuids_work.list))
			drbd_queue_work(&peer_device->connection->sender_work,
					&peer_device->propagate_uuids_work);
	}
	rcu_read_unlock();
}

/* @previous is the current UUID the primary reported before @val.  A resync
 * target keeps @val for the resync end only if @previous is what its sync
 * source holds: only then does the source's data plus the primary's writes
 * since the announcement make up @val.
 */
void drbd_uuid_received_new_current(struct drbd_peer_device *from_pd, u64 val,
				    u64 previous, u64 weak_nodes)
{
	struct drbd_device *device = from_pd->device;
	u64 dagtag = atomic64_read(&from_pd->connection->last_dagtag_sector);
	struct drbd_peer_device *peer_device;
	u64 recipients = 0;
	bool set_current = true;

	down_write(&device->uuid_sem);
	spin_lock_irq(&device->ldev->md.uuid_lock);

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (repl_defers_current_uuid(peer_device->repl_state[NOW])) {
			unsigned int period = READ_ONCE(peer_device->deferral_period);
			u64 prev = previous & ~UUID_PRIMARY;

			if (prev && prev == (peer_device->current_uuid & ~UUID_PRIMARY)) {
				peer_device->deferred_base_uuid = peer_device->current_uuid;
				peer_device->deferred_period = period;
				peer_device->deferred_current_uuid = val;
				peer_device->deferred_weak_nodes = weak_nodes;
			} else if (prev && peer_device->deferred_period == period &&
				   prev == (peer_device->deferred_current_uuid & ~UUID_PRIMARY)) {
				peer_device->deferred_current_uuid = val;
				peer_device->deferred_weak_nodes = weak_nodes;
			} else {
				peer_device->deferred_current_uuid = 0;
			}
			set_current = false;
		}
		if (peer_device->repl_state[NOW] == L_WF_BITMAP_S ||
		    peer_device->repl_state[NOW] == L_SYNC_SOURCE ||
		    peer_device->repl_state[NOW] == L_PAUSED_SYNC_S ||
		    peer_device->repl_state[NOW] == L_ESTABLISHED)
			recipients |= NODE_MASK(peer_device->node_id);

		if (peer_device->disk_state[NOW] == D_DISKLESS)
			recipients |= NODE_MASK(peer_device->node_id);
	}
	rcu_read_unlock();

	/* Cleared above when we are a resync target: the UUID is now recorded
	 * as deferred for the sync source and adopted at resync end.
	 */
	if (!set_current)
		drbd_warn(from_pd, "received new current UUID: %016llX weak_nodes=%016llX (deferred to resync end)\n",
			  val, weak_nodes);

	/* Neither up to date nor a resync target: this generation can not be
	 * adopted, and no resync end will adopt it later either.
	 */
	if (set_current && device->disk_state[NOW] != D_UP_TO_DATE) {
		drbd_warn(from_pd, "not adopting new current UUID %016llX on %s disk\n",
			  val, drbd_disk_str(device->disk_state[NOW]));
		set_current = false;
	}

	if (set_current) {
		u64 old_current = device->ldev->md.current_uuid;
		u64 upd;

		drbd_warn(from_pd, "received new current UUID: %016llX weak_nodes=%016llX\n",
			  val, weak_nodes);

		if (device->disk_state[NOW] == D_UP_TO_DATE)
			recipients |= rotate_current_into_bitmap(device, weak_nodes, dagtag);

		upd = ~weak_nodes; /* These nodes are connected to the primary */
		upd &= __test_bitmap_slots(device); /* of those, I have a bitmap for */
		__set_bitmap_slots(device, val, upd);
		/* Setting bitmap to the (new) current-UUID, means, at this moment
		   we know that we are at the same data as this not connected peer. */

		if (uuid_in_history(&device->ldev->md, val))
			drbd_warn(from_pd, "new current UUID %016llX is in the history already\n",
				  val);
		__drbd_uuid_set_announced(device, val);

		/* Even when the old current UUID was not used as any bitmap
		 * UUID, we still add it to the history. This is relevant, in
		 * particular, when we afterwards perform a sync handshake with
		 * a peer which is not one of the "weak_nodes", but hasn't
		 * received the new current UUID. If we do not add the current
		 * UUID to the history, we will end up with a spurious
		 * unrelated data or split-brain decision. */
		retire_to_history(&device->ldev->md, old_current);
	}

	spin_unlock_irq(&device->ldev->md.uuid_lock);
	downgrade_write(&device->uuid_sem);
	if (set_current)
		drbd_propagate_uuids(device, recipients);
	up_read(&device->uuid_sem);
}

static u64 __set_bitmap_slots(struct drbd_device *device, u64 bitmap_uuid, u64 do_nodes)
{
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	u64 modified = 0;
	int node_id;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		if (node_id == device->ldev->md.node_id)
			continue;
		if (!(do_nodes & NODE_MASK(node_id)))
			continue;
		if (!test_bit(__MDF_HAVE_BITMAP, &peer_md[node_id].flags))
			continue;
		if (peer_md[node_id].bitmap_uuid != bitmap_uuid) {
			drbd_set_peer_bitmap_uuid(&peer_md[node_id], bitmap_uuid,
					     device->resource->dagtag_sector);
			drbd_md_mark_dirty(device);
			modified |= NODE_MASK(node_id);
		}
	}

	return modified;
}

static u64 __test_bitmap_slots(struct drbd_device *device)
{
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	int node_id;
	u64 rv = 0;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		if (peer_md[node_id].bitmap_uuid)
			rv |= NODE_MASK(node_id);
	}

	return rv;
}

/* __test_bitmap_slots_of_peer() operates on view of the world I know the
   SyncSource had. It might be that in the mean time some peers sent more
   recent UUIDs to me. Remove all peers that are on the same UUID as I am
   now from the set of nodes */
static u64 __test_bitmap_slots_of_peer(struct drbd_peer_device *peer_device)
{
	u64 set_bitmap_slots = 0;
	int node_id;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		u64 bitmap_uuid = peer_device->bitmap_uuids[node_id];

		if (bitmap_uuid != 0 && bitmap_uuid != -1)
			set_bitmap_slots |= NODE_MASK(node_id);
	}

	return set_bitmap_slots;
}

static u64
peers_with_current_uuid(struct drbd_device *device, u64 current_uuid)
{
	struct drbd_peer_device *peer_device;
	u64 nodes = 0;

	current_uuid &= ~UUID_PRIMARY;
	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		enum drbd_disk_state peer_disk_state = peer_device->disk_state[NOW];

		if (peer_disk_state < D_INCONSISTENT || peer_disk_state == D_UNKNOWN)
			continue;
		if (current_uuid == (peer_device->current_uuid & ~UUID_PRIMARY))
			nodes |= NODE_MASK(peer_device->node_id);
	}
	rcu_read_unlock();

	return nodes;
}

/* Prepare a sync target's peer slot at resync start: rotate our current UUID
 * into the bitmap, then leave divergence.  As a resync proceeds, bits in the
 * bitmap towards the peer are cleared -- on both the sync source and the sync
 * target.  From then on the bitmap only records the blocks not yet in sync, so
 * it is a convergence bitmap and must no longer be copied to another peer slot.
 * Clear the flag after rotate_current_into_bitmap(), which may (re-)set it on
 * this slot, and persist it before any bit is cleared.  Both under one
 * uuid_lock hold, as the other rotate_current_into_bitmap() callers do, so that
 * a concurrent UUID update can not re-establish divergence on this slot.
 *
 * The caller persists the cleared flag with drbd_md_sync_if_dirty().
 * WARNING: Bits may already be cleared while that write is in flight, so a
 * crash in that window can leave a partially cleared bitmap on disk with the
 * flag still set.  The bitmap would then be taken for a divergence bitmap and
 * could be copied to another peer slot.
 */
void drbd_uuid_resync_starting(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	unsigned long flags;

	if (peer_device->uuid_flags & UUID_FLAG_CRASHED_PRIMARY)
		set_bit(SYNC_SRC_CRASHED_PRI, peer_device->flags);

	spin_lock_irqsave(&device->ldev->md.uuid_lock, flags);
	peer_device->rs_start_uuid = drbd_current_uuid(device);
	rotate_current_into_bitmap(device, 0, device->resource->dagtag_sector);
	clear_bit(__MDF_PEER_DIVERGENCE_BITMAP,
		  &device->ldev->md.peers[peer_device->node_id].flags);
	drbd_md_mark_dirty(device);
	spin_unlock_irqrestore(&device->ldev->md.uuid_lock, flags);
}

/* Prepare a sync source's peer slot at resync start.  The bitmap UUID must be
 * non-zero throughout the resync.  A divergent-generation resync already has a
 * non-zero bitmap UUID.  A same-current forced full resync -- the peer ran
 * "invalidate", so source and target still share a current UUID yet the whole
 * device is out of sync -- has no handshake to set it, so set it to our current
 * UUID here.
 *
 * Then leave divergence, as drbd_uuid_resync_starting() does for the target.
 * Both under one uuid_lock hold.
 */
void drbd_uuid_resync_starting_source(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_peer_md *peer_md = &device->ldev->md.peers[peer_device->node_id];
	unsigned long flags;

	spin_lock_irqsave(&device->ldev->md.uuid_lock, flags);
	if (peer_md->bitmap_uuid == 0 &&
	    (peer_device->current_uuid & ~UUID_PRIMARY) ==
	    (drbd_current_uuid(device) & ~UUID_PRIMARY))
		drbd_set_peer_bitmap_uuid(peer_md, drbd_current_uuid(device),
					  device->resource->dagtag_sector);
	clear_bit(__MDF_PEER_DIVERGENCE_BITMAP, &peer_md->flags);
	drbd_md_mark_dirty(device);
	spin_unlock_irqrestore(&device->ldev->md.uuid_lock, flags);
}

u64 drbd_uuid_resync_finished(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_md *md = &device->ldev->md;
	unsigned long flags;
	int i;
	u64 ss_nz_bm; /* sync_source has non zero bitmap for. expressed as nodemask */
	u64 pwcu; /* peers with current uuid */
	u64 behind, in_sync;
	u64 old_current;
	u64 newer;

	spin_lock_irqsave(&device->ldev->md.uuid_lock, flags);
	old_current = drbd_current_uuid(device);
	/* First, so that our previous current UUID can take its place in the history */
	__drbd_uuid_set_current_unchecked(device, peer_device->current_uuid);

	/* Inherit the history of the sync source; push oldest first to keep its order */
	for (i = ARRAY_SIZE(peer_device->history_uuids) - 1; i >= 0; i--)
		_drbd_uuid_push_history(device, peer_device->history_uuids[i] & ~UUID_PRIMARY);

	/* The entries that sit where the sync source has them, as far as it vouches */
	for (i = 0; i < peer_device->history_ordered; i++)
		if (!md->history_uuids[i] ||
		    md->history_uuids[i] != (peer_device->history_uuids[i] & ~UUID_PRIMARY))
			break;
	md->history_ordered = i;

	/* The bitmap UUIDs of the sync source: findable, but not ordered */
	for (i = 0; i < DRBD_PEERS_MAX; i++)
		if (peer_device->bitmap_uuids[i] != -1)
			inject_history(md, peer_device->bitmap_uuids[i]);

	ss_nz_bm = __test_bitmap_slots_of_peer(peer_device);
	pwcu = peers_with_current_uuid(device, peer_device->current_uuid);

	/* A peer without a bitmap UUID was in sync with us up to now. That is
	 * no longer the generation of rs_start_uuid when another resync
	 * finished while this one was paused.
	 */
	behind = ss_nz_bm & ~pwcu;
	in_sync = behind & ~__test_bitmap_slots(device);
	newer = __set_bitmap_slots(device, old_current, in_sync);
	newer |= __set_bitmap_slots(device, peer_device->rs_start_uuid, behind & ~in_sync);
	__set_bitmap_slots(device, 0, ~ss_nz_bm | pwcu);
	spin_unlock_irqrestore(&device->ldev->md.uuid_lock, flags);

	return newer;
}

/*
 * Adopt the new current UUID a primary announced while we were resync target
 * of @peer_device, deferred by drbd_uuid_received_new_current().  The resync
 * completed, so we hold the sync source's data.  A write the primary sent us
 * after the announcement is either on the sync source as well, or we refused
 * it and the primary still holds it.  That holds at an unstable resync end as
 * well, where the disk stays Inconsistent: without adopting it there, we would
 * return to the primary at the predecessor UUID, and the primary would not
 * accept us.
 *
 * Do not adopt it when blocks are still out of sync with the sync source, or
 * when the sync source moved on to a different generation since the
 * announcement; that generation is not known to descend from it.  Do not adopt
 * it either when it was deferred before this node last became resync target
 * or Behind towards @peer_device: writes of that generation may be missing.
 *
 * Called with uuid_sem held for writing.
 */
void drbd_uuid_adopt_deferred(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	bool complete = drbd_bm_total_weight(peer_device) == 0;
	u64 val, base, source, weak, old_current = 0;
	unsigned long flags;
	bool adopt;

	spin_lock_irqsave(&device->ldev->md.uuid_lock, flags);
	val = peer_device->deferred_current_uuid & ~UUID_PRIMARY;
	base = peer_device->deferred_base_uuid & ~UUID_PRIMARY;
	source = peer_device->current_uuid & ~UUID_PRIMARY;
	peer_device->deferred_current_uuid = 0;

	adopt = val && peer_device->deferred_period == peer_device->deferral_period &&
		(source == val || source == base) &&
		(drbd_current_uuid(device) & ~UUID_PRIMARY) != val && complete;
	if (adopt) {
		old_current = device->ldev->md.current_uuid;
		/* The sync source holds our data as of now, at its own UUID. */
		if (source != val)
			__set_bitmap_slots(device, peer_device->current_uuid,
					   NODE_MASK(peer_device->node_id));
		/* The nodes the primary did not reach stay at the UUID we leave.
		 * A node lost since then holds @val and keeps a free slot.
		 */
		weak = peer_device->deferred_weak_nodes & ~NODE_MASK(peer_device->node_id);
		__set_bitmap_slots(device, old_current, weak & ~__test_bitmap_slots(device));
		__drbd_uuid_set_announced(device, val);
		retire_to_history(&device->ldev->md, old_current);
	}
	spin_unlock_irqrestore(&device->ldev->md.uuid_lock, flags);

	if (adopt) {
		drbd_info(peer_device, "adopting deferred new current UUID %016llX (was %016llX)\n",
			  val, old_current);
		/* No state change sends UUIDs to the sync source at a resync end. */
		drbd_propagate_uuids(device, ~0ULL);
	} else if (val && source != val && source != base) {
		drbd_info(peer_device, "dropping deferred new current UUID %016llX, sync source moved on to %016llX\n",
			  val, source);
	}
}

bool drbd_uuid_set_exposed(struct drbd_device *device, u64 val, bool log)
{
	if ((device->exposed_data_uuid & ~UUID_PRIMARY) == (val & ~UUID_PRIMARY) ||
	    val == UUID_JUST_CREATED)
		return false;

	if (device->resource->role[NOW] == R_PRIMARY)
		val |= UUID_PRIMARY;
	else
		val &= ~UUID_PRIMARY;

	device->exposed_data_uuid = val;

	if (log)
		drbd_info(device, "Setting exposed data uuid: %016llX\n", (unsigned long long)val);

	return true;
}

static const char *name_of_node_id(struct drbd_resource *resource, int node_id)
{
	/* Caller need to hold rcu_read_lock */
	struct drbd_connection *connection = drbd_connection_by_node_id(resource, node_id);

	return connection ? rcu_dereference(connection->transport.net_conf)->name : "";
}

/* Drains before any UUID changes, so an abort leaves UUIDs and bits as they were */
static int suspend_io_uuid_unlocked(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	int err;

	spin_unlock_irq(&device->ldev->md.uuid_lock);
	err = drbd_suspend_io_receiver(peer_device);
	spin_lock_irq(&device->ldev->md.uuid_lock);
	return err;
}

/* Called with application writes drained by the caller */
static void forget_bitmap(struct drbd_device *device, int node_id)
{
	int bitmap_index = device->ldev->md.peers[node_id].bitmap_index;
	const char *name;

	if (_drbd_bm_total_weight(device, bitmap_index) == 0)
		return;

	spin_unlock_irq(&device->ldev->md.uuid_lock);
	rcu_read_lock();
	name = name_of_node_id(device->resource, node_id);
	drbd_info(device, "clearing bitmap UUID and content (%lu bits) for node %d (%s)(slot %d)\n",
		  _drbd_bm_total_weight(device, bitmap_index), node_id, name, bitmap_index);
	rcu_read_unlock();
	drbd_bm_lock(device, "forget_bitmap()", BM_LOCK_TEST | BM_LOCK_SET);
	_drbd_bm_clear_many_bits(device, bitmap_index, 0, -1UL);
	drbd_bm_unlock(device);
	drbd_md_mark_dirty(device);
	spin_lock_irq(&device->ldev->md.uuid_lock);
}

static int copy_bitmap(struct drbd_peer_device *receiving_pd, int from_id, int to_id)
{
	struct drbd_device *device = receiving_pd->device;
	struct drbd_peer_device *peer_device = peer_device_by_node_id(device, to_id);
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	u64 previous_bitmap_uuid;
	int from_index, to_index;
	const char *from_name, *to_name;
	int err;

	err = suspend_io_uuid_unlocked(receiving_pd);
	if (err)
		return err;

	previous_bitmap_uuid = peer_md[to_id].bitmap_uuid;
	from_index = peer_md[from_id].bitmap_index;
	to_index = peer_md[to_id].bitmap_index;
	drbd_set_peer_bitmap_uuid(&peer_md[to_id], peer_md[from_id].bitmap_uuid,
			     peer_md[from_id].bitmap_dagtag);

	/* Pretending that the updated UUID was sent is a hack.
	   Unfortunately Necessary to not interrupt the handshake */
	if (peer_device && peer_device->comm_bitmap_uuid == previous_bitmap_uuid)
		peer_device->comm_bitmap_uuid = peer_md[from_id].bitmap_uuid;

	spin_unlock_irq(&device->ldev->md.uuid_lock);
	rcu_read_lock();
	from_name = name_of_node_id(device->resource, from_id);
	to_name = name_of_node_id(device->resource, to_id);
	drbd_info(device, "Node %d (%s) synced up to node %d (%s). copying bitmap slot %d to %d.\n",
		  to_id, to_name, from_id, from_name, from_index, to_index);
	rcu_read_unlock();
	drbd_bm_lock(device, "copy_bitmap()", BM_LOCK_ALL);
	drbd_bm_copy_slot(device, from_index, to_index);
	/* the copy carries the reason the bits were set for */
	assign_bit(__MDF_PEER_BITMAP_AUTHORITATIVE, &peer_md[to_id].flags,
		   test_bit(__MDF_PEER_BITMAP_AUTHORITATIVE, &peer_md[from_id].flags) &&
		   _drbd_bm_total_weight(device, to_index) != 0);
	peer_md[to_id].placeholder_src = peer_md[from_id].placeholder_src;
	peer_md[to_id].placeholder_src_complete = peer_md[from_id].placeholder_src_complete;
	drbd_bm_unlock(device);
	drbd_resume_io(device);
	drbd_md_mark_dirty(device);
	spin_lock_irq(&device->ldev->md.uuid_lock);
	return 0;
}

/* Find a peer slot holding the given bitmap UUID, to be used as a copy source.
 * Prefer, in order:
 *   1. a divergence bitmap with an allocated bitmap (MDF_HAVE_BITMAP);
 *   2. any other divergence bitmap (e.g. a day0 slot);
 *   3. any matching slot, so callers can still distinguish "UUID unknown" (-1)
 *      from "UUID known but only as a convergence bitmap being cleared by a
 *      resync", which cannot be copied from.
 */
static int find_node_id_by_bitmap_uuid(struct drbd_device *device, u64 bm_uuid)
{
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	int node_id, any = -1, divergence = -1;

	bm_uuid &= ~UUID_PRIMARY;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		if ((peer_md[node_id].bitmap_uuid & ~UUID_PRIMARY) != bm_uuid)
			continue;
		if (any == -1)
			any = node_id;
		if (!is_divergence_bitmap(&peer_md[node_id]))
			continue;
		if (test_bit(__MDF_HAVE_BITMAP, &peer_md[node_id].flags))
			return node_id;
		if (divergence == -1)
			divergence = node_id;
	}

	return divergence != -1 ? divergence : any;
}

static bool node_connected(struct drbd_resource *resource, int node_id)
{
	struct drbd_connection *connection;
	bool r = false;

	rcu_read_lock();
	connection = drbd_connection_by_node_id(resource, node_id);
	if (connection)
		r = connection->cstate[NOW] == C_CONNECTED;
	rcu_read_unlock();

	return r;
}

/* Returns whether it copied a slot, or a negative error */
static int detect_copy_ops_on_peer(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	struct drbd_resource *resource = device->resource;
	int node_id1, node_id2, from_id;
	u64 peer_bm_uuid;
	bool modified = false;
	int err;

	for (node_id1 = 0; node_id1 < DRBD_NODE_ID_MAX; node_id1++) {
		if (device->ldev->md.peers[node_id1].bitmap_index == -1)
			continue;

		if (node_connected(resource, node_id1))
			continue;

		peer_bm_uuid = peer_device->bitmap_uuids[node_id1];
		if (peer_bm_uuid == 0 || peer_bm_uuid == -1ULL)
			continue;

		peer_bm_uuid &= ~UUID_PRIMARY;
		for (node_id2 = node_id1 + 1; node_id2 < DRBD_NODE_ID_MAX; node_id2++) {
			if (device->ldev->md.peers[node_id2].bitmap_index == -1)
				continue;

			if (node_connected(resource, node_id2))
				continue;

			if (peer_bm_uuid == (peer_device->bitmap_uuids[node_id2] & ~UUID_PRIMARY))
				goto found;
		}
	}
	return false;

found:
	from_id = find_node_id_by_bitmap_uuid(device, peer_bm_uuid);
	if (from_id == -1) {
		if (peer_md[node_id1].bitmap_uuid == 0 && peer_md[node_id2].bitmap_uuid == 0)
			return false;
		drbd_err(peer_device, "unexpected\n");
		drbd_err(peer_device, "In UUIDs from node %d found equal UUID (%llX) for nodes %d %d\n",
			 peer_device->node_id, peer_bm_uuid, node_id1, node_id2);
		drbd_err(peer_device, "I have %llX for node_id=%d\n",
			 peer_md[node_id1].bitmap_uuid, node_id1);
		drbd_err(peer_device, "I have %llX for node_id=%d\n",
			 peer_md[node_id2].bitmap_uuid, node_id2);
		return false;
	}

	if (!test_bit(__MDF_HAVE_BITMAP, &peer_md[from_id].flags))
		return false;

	/* Only copy from a divergence bitmap, never from a convergence bitmap
	 * that is being cleared by an ongoing resync.
	 */
	if (!is_divergence_bitmap(&peer_md[from_id]))
		return false;

	if (from_id != node_id1 &&
	    peer_md[node_id1].bitmap_uuid != peer_bm_uuid) {
		err = copy_bitmap(peer_device, from_id, node_id1);
		if (err)
			return err;
		modified = true;

	}
	if (from_id != node_id2 &&
	    peer_md[node_id2].bitmap_uuid != peer_bm_uuid) {
		err = copy_bitmap(peer_device, from_id, node_id2);
		if (err)
			return err;
		modified = true;
	}

	return modified;
}

/* The peer reports a current UUID this node has left since. If this node held
 * the bitmap UUID of the peer's slot before that UUID, the bits of the slot
 * cover what the peer lacks: name the UUID the peer holds, keep the bits.
 */
static bool advance_bitmap_uuid(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_md *md = &device->ldev->md;
	struct drbd_peer_md *peer_md = &md->peers[peer_device->node_id];
	const int my_node_id = device->resource->res_opts.node_id;
	u64 previous = peer_md->bitmap_uuid;
	int slot_pos, peer_pos;

	if (peer_device->repl_state[NOW] < L_ESTABLISHED ||
	    peer_device->bitmap_uuids[my_node_id] != 0 ||
	    (peer_device->uuid_flags & UUID_FLAG_SYNC_TARGET) ||
	    (peer_device->comm_uuid_flags & UUID_FLAG_SYNC_TARGET))
		return false;

	slot_pos = retired_uuid_pos(md, previous);
	peer_pos = retired_uuid_pos(md, peer_device->current_uuid);
	if (slot_pos == -1 || peer_pos <= slot_pos)
		return false;

	/* Not drbd_set_peer_bitmap_uuid(): the dagtag still says where the bits start */
	peer_md->bitmap_uuid = md->retired_uuids[peer_pos];
	drbd_md_mark_dirty(device);
	drbd_info(peer_device, "Advanced bitmap UUID from %016llX to %016llX\n",
		  (unsigned long long)previous,
		  (unsigned long long)peer_md->bitmap_uuid);
	return true;
}

int drbd_uuid_detect_finished_resyncs(struct drbd_peer_device *peer_device)
{
	u64 peer_current_uuid = peer_device->current_uuid & ~UUID_PRIMARY;
	struct drbd_device *device = peer_device->device;
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	const int my_node_id = device->resource->res_opts.node_id;
	bool write_bm = false;
	bool filled = false;
	bool advanced = false;
	bool current_equal, resolved_only;
	int node_id, ret;
	int err = 0;

	current_equal = peer_current_uuid == (drbd_resolved_uuid(peer_device, NULL) & ~UUID_PRIMARY) &&
		!(peer_device->uuid_flags & UUID_FLAG_SYNC_TARGET) &&
		!(peer_device->comm_uuid_flags & UUID_FLAG_SYNC_TARGET);
	/* Equal only through the UUID a running resync brings us to: the slots of
	 * other nodes hold what it changes; drbd_uuid_resync_finished() sets them
	 */
	resolved_only = current_equal &&
		peer_current_uuid != (drbd_current_uuid(device) & ~UUID_PRIMARY);

	spin_lock_irq(&device->ldev->md.uuid_lock);

	if (peer_device->repl_state[NOW] == L_OFF && current_equal) {
		u64 bm_to_peer = peer_device->comm_bitmap_uuid & ~UUID_PRIMARY;
		u64 bm_towards_me = peer_device->bitmap_uuids[my_node_id] & ~UUID_PRIMARY;

		if (bm_towards_me != 0 && bm_to_peer == 0 &&
		    bm_towards_me != peer_current_uuid) {
			if (peer_device->comm_bm_set == 0 && peer_device->dirty_bits == 0) {
				drbd_info(peer_device, "Peer missed end of resync, 0 to sync\n");
				if (peer_device->connection->agreed_pro_version < 124)
					set_bit(RS_PEER_MISSED_END, peer_device->flags);
			} else {
				drbd_info(peer_device, "Peer missed end of resync\n");
				set_bit(RS_PEER_MISSED_END, peer_device->flags);
			}
		}
		if (bm_towards_me == 0 && bm_to_peer != 0 &&
		    bm_to_peer != peer_current_uuid) {
			if (peer_device->comm_bm_set == 0 && peer_device->dirty_bits == 0) {
				int peer_node_id = peer_device->node_id;

				drbd_info(peer_device,
					"Missed end of resync as sync-source, no bits to sync\n");
				drbd_set_peer_bitmap_uuid(&peer_md[peer_node_id], 0, 0);
				peer_device->comm_bitmap_uuid = 0;
				drbd_md_mark_dirty(device);
				if (peer_device->connection->agreed_pro_version < 124)
					set_bit(RS_SOURCE_MISSED_END, peer_device->flags);
			} else {
				drbd_info(peer_device, "Missed end of resync as sync-source\n");
				set_bit(RS_SOURCE_MISSED_END, peer_device->flags);
			}
		}
		spin_unlock_irq(&device->ldev->md.uuid_lock);
		return 0;
	}

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_device *pd2;

		if (node_id == device->ldev->md.node_id)
			continue;

		if (!test_bit(__MDF_HAVE_BITMAP, &peer_md[node_id].flags) &&
		    !test_bit(__MDF_NODE_EXISTS, &peer_md[node_id].flags))
			continue;

		pd2 = peer_device_by_node_id(device, node_id);
		if (pd2 && pd2 != peer_device && pd2->repl_state[NOW] > L_ESTABLISHED)
			continue;

		/* A resync target reports its source's current UUID without
		 * UUID_FLAG_SYNC_TARGET: its slot is in use until it is consistent.
		 */
		if (node_id == peer_device->node_id &&
		    (peer_device->uuid_flags & UUID_FLAG_INCONSISTENT))
			continue;

		if (peer_device->bitmap_uuids[node_id] == 0 && peer_md[node_id].bitmap_uuid != 0) {
			int from_node_id;

			if (resolved_only && node_id != peer_device->node_id) {
				drbd_info(peer_device, "Keeping bitmap for node %d until the resync ends\n",
					  node_id);
			} else if (current_equal) {
				bool drained = false;

				if (node_id != peer_device->node_id &&
				    test_bit(__MDF_HAVE_BITMAP, &peer_md[node_id].flags) &&
				    _drbd_bm_total_weight(device, peer_md[node_id].bitmap_index)) {
					err = suspend_io_uuid_unlocked(peer_device);
					if (err)
						break;
					drained = true;
				}
				drbd_set_peer_bitmap_uuid(&peer_md[node_id], 0, 0);
				if (node_id == peer_device->node_id)
					drbd_print_uuids(peer_device, "updated UUIDs");
				else if (test_bit(__MDF_HAVE_BITMAP, &peer_md[node_id].flags))
					forget_bitmap(device, node_id);
				else
					drbd_info(device, "Clearing bitmap UUID for node %d\n",
						  node_id);
				if (drained)
					drbd_resume_io(device);
				drbd_md_mark_dirty(device);
				write_bm = true;
			}

			from_node_id = find_node_id_by_bitmap_uuid(device, peer_current_uuid);
			if (from_node_id != -1 && node_id != from_node_id &&
			    is_divergence_bitmap(&peer_md[from_node_id]) &&
			    dagtag_newer(peer_md[from_node_id].bitmap_dagtag,
					 peer_md[node_id].bitmap_dagtag)) {
				if (test_bit(__MDF_HAVE_BITMAP, &peer_md[node_id].flags) &&
				    test_bit(__MDF_HAVE_BITMAP, &peer_md[from_node_id].flags)) {
					err = copy_bitmap(peer_device, from_node_id, node_id);
					if (err)
						break;
				} else {
					drbd_info(device, "Node %d synced up to node %d.\n",
						  node_id, from_node_id);
				}
				drbd_md_mark_dirty(device);
				filled = true;
			}
		}
	}

	if (!err) {
		ret = detect_copy_ops_on_peer(peer_device);
		if (ret < 0)
			err = ret;
		else if (ret)
			write_bm = true;
	}
	if (!err && !current_equal)
		advanced = advance_bitmap_uuid(peer_device);
	spin_unlock_irq(&device->ldev->md.uuid_lock);

	if (advanced && !write_bm && !filled)
		drbd_propagate_uuids(device, ~NODE_MASK(peer_device->node_id));

	if (write_bm || filled) {
		u64 to_nodes = filled ? -1 : ~NODE_MASK(peer_device->node_id);

		drbd_propagate_uuids(device, to_nodes);
		drbd_bitmap_io(device, &drbd_bm_write_copy_pages,
			       "detect_finished_resyncs()", BM_LOCK_BULK, NULL);
	}
	return err;
}

int drbd_bmio_set_all_n_write(struct drbd_device *device,
			      struct drbd_peer_device *peer_device)
{
	drbd_bm_set_all(device);
	return drbd_bm_write(device, NULL);
}

/**
 * drbd_bmio_set_n_write() - io_fn for drbd_queue_bitmap_io() or drbd_bitmap_io()
 * @device:	DRBD device.
 * @peer_device: Peer DRBD device.
 *
 * Sets all bits in the bitmap towards one peer and writes the whole bitmap to stable storage.
 */
int drbd_bmio_set_n_write(struct drbd_device *device,
			  struct drbd_peer_device *peer_device)
{
	int rv = -EIO;

	drbd_md_set_peer_flag(peer_device, __MDF_PEER_FULL_SYNC);
	drbd_md_sync(device);
	drbd_bm_set_many_bits(peer_device, 0, -1UL);

	rv = drbd_bm_write(device, NULL);

	if (!rv) {
		drbd_md_clear_peer_flag(peer_device, __MDF_PEER_FULL_SYNC);
		drbd_md_sync(device);
	}

	return rv;
}

/**
 * drbd_bmio_set_allocated_n_write() - io_fn for drbd_queue_bitmap_io() or drbd_bitmap_io()
 * @device:	DRBD device.
 * @peer_device: parameter ignored
 *
 * Sets all bits in all allocated bitmap slots and writes it to stable storage.
 */
int drbd_bmio_set_allocated_n_write(struct drbd_device *device,
				    struct drbd_peer_device *peer_device)
{
	const int my_node_id = device->resource->res_opts.node_id;
	struct drbd_md *md = &device->ldev->md;
	int rv = -EIO;
	int node_id, bitmap_index;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		if (node_id == my_node_id)
			continue;
		bitmap_index = md->peers[node_id].bitmap_index;
		if (bitmap_index == -1)
			continue;
		_drbd_bm_set_many_bits(device, bitmap_index, 0, -1UL);
	}
	rv = drbd_bm_write(device, NULL);

	return rv;
}

/**
 * drbd_bmio_clear_all_n_write() - io_fn for drbd_queue_bitmap_io() or drbd_bitmap_io()
 * @device:	DRBD device.
 * @peer_device: Peer DRBD device.
 *
 * Clears all bits in the bitmap and writes the whole bitmap to stable storage.
 */
int drbd_bmio_clear_all_n_write(struct drbd_device *device,
			    struct drbd_peer_device *peer_device)
{
	drbd_resume_al(device);
	drbd_bm_clear_all(device);
	return drbd_bm_write(device, NULL);
}

int drbd_bmio_clear_one_peer(struct drbd_device *device,
			     struct drbd_peer_device *peer_device)
{
	drbd_bm_clear_many_bits(peer_device, 0, -1UL);
	return drbd_bm_write(device, NULL);
}

static int w_bitmap_io(struct drbd_work *w, int unused)
{
	struct bm_io_work *work =
		container_of(w, struct bm_io_work, w);
	struct drbd_device *device = work->device;
	int rv = -EIO;

	if (get_ldev(device)) {
		if (work->flags & BM_LOCK_SINGLE_SLOT)
			drbd_bm_slot_lock(work->peer_device, work->why, work->flags);
		else
			drbd_bm_lock(device, work->why, work->flags);
		rv = work->io_fn(device, work->peer_device);
		if (work->flags & BM_LOCK_SINGLE_SLOT)
			drbd_bm_slot_unlock(work->peer_device);
		else
			drbd_bm_unlock(device);
		put_ldev(device);
	}

	if (work->done)
		work->done(device, work->peer_device, rv);

	if (atomic_dec_and_test(&device->pending_bitmap_work.n))
		wake_up(&device->misc_wait);
	kfree(work);

	return 0;
}

void drbd_queue_pending_bitmap_work(struct drbd_device *device)
{
	unsigned long flags;

	spin_lock_irqsave(&device->pending_bitmap_work.q_lock, flags);
	spin_lock(&device->resource->work.q_lock);
	list_splice_tail_init(&device->pending_bitmap_work.q, &device->resource->work.q);
	spin_unlock(&device->resource->work.q_lock);
	spin_unlock_irqrestore(&device->pending_bitmap_work.q_lock, flags);
	wake_up(&device->resource->work.q_wait);
}

/**
 * drbd_queue_bitmap_io() - Queues an IO operation on the whole bitmap
 * @device:	DRBD device.
 * @io_fn:	IO callback to be called when bitmap IO is possible
 * @done:	callback to be called after the bitmap IO was performed
 * @why:	Descriptive text of the reason for doing the IO
 * @flags:	Bitmap operation flags
 * @peer_device: Peer DRBD device.
 *
 * While IO on the bitmap happens we freeze application IO thus we ensure
 * that drbd_set_out_of_sync() can not be called. This function MAY ONLY be
 * called from sender context. It MUST NOT be used while a previous such
 * work is still pending!
 *
 * Its worker function encloses the call of io_fn() by get_ldev() and
 * put_ldev().
 */
void drbd_queue_bitmap_io(struct drbd_device *device,
			  int (*io_fn)(struct drbd_device *, struct drbd_peer_device *),
			  void (*done)(struct drbd_device *, struct drbd_peer_device *, int),
			  char *why, enum bm_flag flags,
			  struct drbd_peer_device *peer_device)
{
	struct bm_io_work *bm_io_work;

	D_ASSERT(device, current == device->resource->worker.task);

	bm_io_work = kmalloc_obj(*bm_io_work, GFP_NOIO);
	if (!bm_io_work) {
		if (done)
			done(device, peer_device, -ENOMEM);
		return;
	}
	bm_io_work->w.cb = w_bitmap_io;
	bm_io_work->device = device;
	bm_io_work->peer_device = peer_device;
	bm_io_work->io_fn = io_fn;
	bm_io_work->done = done;
	bm_io_work->why = why;
	bm_io_work->flags = flags;

	/*
	 * Whole-bitmap operations can only take place when there is no
	 * concurrent application I/O.  We ensure exclusion between the two
	 * types of I/O  with the following mechanism:
	 *
	 *  - device->ap_bio_cnt keeps track of the number of application I/O
	 *    requests in progress.
	 *
	 *  - A non-empty device->pending_bitmap_work list indicates that
	 *    whole-bitmap I/O operations are pending, and no new application
	 *    I/O should be started.  We make sure that the list doesn't appear
	 *    empty system wide before trying to queue the whole-bitmap I/O.
	 *
	 *  - In dec_ap_bio(), we decrement device->ap_bio_cnt.  If it reaches
	 *    zero and the device->pending_bitmap_work list is non-empty, we
	 *    queue the whole-bitmap operations.
	 *
	 *  - In inc_ap_bio(), we increment device->ap_bio_cnt before checking
	 *    if the device->pending_bitmap_work list is non-empty.  If
	 *    device->pending_bitmap_work is non-empty, we immediately call
	 *    dec_ap_bio().
	 *
	 * This ensures that whenever there is pending whole-bitmap I/O, we
	 * realize in dec_ap_bio().
	 *
	 */

	/* no one should accidentally schedule the next bitmap IO
	 * when it is only half-queued yet */
	atomic_inc(&device->ap_bio_cnt[WRITE]);
	atomic_inc(&device->pending_bitmap_work.n);
	spin_lock_irq(&device->pending_bitmap_work.q_lock);
	list_add_tail(&bm_io_work->w.list, &device->pending_bitmap_work.q);
	spin_unlock_irq(&device->pending_bitmap_work.q_lock);
	dec_ap_bio(device, WRITE);  /* may move to actual work queue */
}

/**
 * drbd_bitmap_io() -  Does an IO operation on the whole bitmap
 * @device:	DRBD device.
 * @io_fn:	IO callback to be called when bitmap IO is possible
 * @why:	Descriptive text of the reason for doing the IO
 * @flags:	Bitmap operation flags
 * @peer_device: Peer DRBD device.
 *
 * freezes application IO while that the actual IO operations runs. This
 * functions MAY NOT be called from sender context.
 */
int drbd_bitmap_io(struct drbd_device *device,
		int (*io_fn)(struct drbd_device *, struct drbd_peer_device *),
		char *why, enum bm_flag flags,
		struct drbd_peer_device *peer_device)
{
	/* Only suspend io, if some operation is supposed to be locked out */
	const bool do_suspend_io = flags & (BM_LOCK_CLEAR|BM_LOCK_SET|BM_LOCK_TEST);
	int rv;

	D_ASSERT(device, current != device->resource->worker.task);

	if (!device->bitmap)
		return 0;

	if (do_suspend_io)
		drbd_suspend_io(device, WRITE_ONLY);

	if (flags & BM_LOCK_SINGLE_SLOT)
		drbd_bm_slot_lock(peer_device, why, flags);
	else
		drbd_bm_lock(device, why, flags);

	rv = io_fn(device, peer_device);

	if (flags & BM_LOCK_SINGLE_SLOT)
		drbd_bm_slot_unlock(peer_device);
	else
		drbd_bm_unlock(device);

	if (do_suspend_io)
		drbd_resume_io(device);

	return rv;
}

void drbd_md_set_peer_flag(struct drbd_peer_device *peer_device,
			   enum mdf_peer_flag_bit flag_bit)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_md *md = &device->ldev->md;

	if (!test_and_set_bit(flag_bit, &md->peers[peer_device->node_id].flags))
		drbd_md_mark_dirty(device);
}

void drbd_md_clear_peer_flag(struct drbd_peer_device *peer_device,
			     enum mdf_peer_flag_bit flag_bit)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_md *md = &device->ldev->md;

	if (test_and_clear_bit(flag_bit, &md->peers[peer_device->node_id].flags))
		drbd_md_mark_dirty(device);
}

int drbd_md_test_flag(struct drbd_backing_dev *bdev, enum mdf_flag flag)
{
	return (bdev->md.flags & flag) != 0;
}

/* The last out-of-sync bit toward this slot is gone, and with it the reason
 * the bits were set for.  Called under the bitmap lock, with the disk attached.
 */
void drbd_md_slot_emptied(struct drbd_device *device, int bitmap_index)
{
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	int node_id;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		if (peer_md[node_id].bitmap_index != bitmap_index)
			continue;
		peer_md[node_id].placeholder_src = 0;
		peer_md[node_id].placeholder_src_complete = true;
		if (test_and_clear_bit(__MDF_PEER_BITMAP_AUTHORITATIVE, &peer_md[node_id].flags))
			drbd_md_mark_dirty(device);
	}
}

/* Every bit standing toward a peer may be one that peer lacks: a crashed
 * Primary's activity log replay marks the crash window toward all of them.
 */
void drbd_md_set_bitmaps_authoritative(struct drbd_device *device)
{
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	int node_id;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		if (!test_bit(__MDF_HAVE_BITMAP, &peer_md[node_id].flags))
			continue;
		if (_drbd_bm_total_weight(device, peer_md[node_id].bitmap_index) == 0)
			continue;
		if (!test_and_set_bit(__MDF_PEER_BITMAP_AUTHORITATIVE, &peer_md[node_id].flags))
			drbd_md_mark_dirty(device);
	}
}

bool drbd_md_test_peer_flag(struct drbd_peer_device *peer_device, enum mdf_peer_flag_bit flag_bit)
{
	struct drbd_md *md = &peer_device->device->ldev->md;

	if (peer_device->bitmap_index == -1)
		return false;

	return test_bit(flag_bit, &md->peers[peer_device->node_id].flags);
}

static void md_sync_timer_fn(struct timer_list *t)
{
	struct drbd_device *device = timer_container_of(device, t, md_sync_timer);

	drbd_device_post_work(device, MD_SYNC);
}


void lock_all_resources(void)
{
	struct drbd_resource *resource;
	int __maybe_unused i = 0;

	mutex_lock(&resources_mutex);
	local_irq_disable();
	for_each_resource(resource, &drbd_resources)
		read_lock(&resource->state_rwlock);
}

void unlock_all_resources(void)
{
	struct drbd_resource *resource;

	for_each_resource(resource, &drbd_resources)
		read_unlock(&resource->state_rwlock);
	local_irq_enable();
	mutex_unlock(&resources_mutex);
}

long twopc_timeout(struct drbd_resource *resource)
{
	return resource->res_opts.twopc_timeout * HZ/10;
}

u64 directly_connected_nodes(struct drbd_resource *resource, enum which_state which)
{
	u64 directly_connected = 0;
	struct drbd_connection *connection;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (connection->cstate[which] < C_CONNECTED)
			continue;
		directly_connected |= NODE_MASK(connection->peer_node_id);
	}
	rcu_read_unlock();

	return directly_connected;
}

static sector_t bm_sect_to_max_capacity(const struct drbd_md *md, sector_t bm_sect)
{
	/* we do our meta data IO in 4k units */
	u64 bm_bytes = ALIGN_DOWN(bm_sect << SECTOR_SHIFT, 4096);
	u64 bm_bytes_per_peer = div_u64(bm_bytes, md->max_peers);
	u64 bm_bits_per_peer = bm_bytes_per_peer * BITS_PER_BYTE;

	return bm_bits_per_peer << (md->bm_block_shift - SECTOR_SHIFT);
}


/**
 * drbd_get_max_capacity() - Returns the capacity for user-data on the local backing device
 * @device: The DRBD device.
 * @bdev: Meta data block device.
 * @warn: Whether to warn when size is clipped.
 *
 * This function returns the capacity for user-data on the local backing
 * device. In the case of internal meta-data, this is the backing disk size
 * reduced by the meta-data size. In the case of external meta-data, this is
 * the size of the backing disk.
 */
sector_t drbd_get_max_capacity(
		struct drbd_device *device, struct drbd_backing_dev *bdev, bool warn)
{
	unsigned int bm_max_peers = bdev->md.max_peers;
	unsigned int bm_block_size = bdev->md.bm_block_size;
	sector_t backing_bdev_capacity = drbd_get_capacity(bdev->backing_bdev);
	sector_t bm_sect;
	sector_t backing_capacity_remaining;
	sector_t metadata_limit;
	sector_t max_capacity;

	switch (bdev->md.meta_dev_idx) {
	case DRBD_MD_INDEX_INTERNAL:
	case DRBD_MD_INDEX_FLEX_INT:
		bm_sect = bdev->md.al_offset - bdev->md.bm_offset;
		backing_capacity_remaining = drbd_md_first_sector(bdev);
		break;
	case DRBD_MD_INDEX_FLEX_EXT:
		bm_sect = bdev->md.md_size_sect - bdev->md.bm_offset;
		backing_capacity_remaining = backing_bdev_capacity;
		break;
	default:
		bm_sect = DRBD_BM_SECTORS_INDEXED;
		backing_capacity_remaining = backing_bdev_capacity;
	}

	metadata_limit = bm_sect_to_max_capacity(&bdev->md, bm_sect);

	dynamic_drbd_dbg(device,
			"Backing device capacity: %llus, remaining: %llus, bitmap sectors: %llus\n",
			(unsigned long long) backing_bdev_capacity,
			(unsigned long long) backing_capacity_remaining,
			(unsigned long long) bm_sect);
	dynamic_drbd_dbg(device,
			"Max peers: %u, bytes_per_bit: %u, metadata limit: %llus, hard limit: %llus\n",
			bm_max_peers, bm_block_size,
			(unsigned long long) metadata_limit,
			(unsigned long long) DRBD_MAX_SECTORS);

	max_capacity = backing_capacity_remaining;
	if (max_capacity > DRBD_MAX_SECTORS) {
		if (warn)
			drbd_warn(device, "Device size clipped from %llus to %llus due to DRBD limitations\n",
					(unsigned long long) max_capacity,
					(unsigned long long) DRBD_MAX_SECTORS);
		max_capacity = DRBD_MAX_SECTORS;
	}
	if (max_capacity > metadata_limit) {
		if (warn)
			drbd_warn(device, "Device size clipped from %llus to %llus due to metadata size\n",
					(unsigned long long) max_capacity,
					(unsigned long long) metadata_limit);
		max_capacity = metadata_limit;
	}
	return max_capacity;
}

/* this is about cluster partitions, not block device partitions */
sector_t drbd_partition_data_capacity(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	sector_t capacity = (sector_t)(-1);

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (test_bit(HAVE_SIZES, peer_device->flags)) {
			dynamic_drbd_dbg(peer_device, "d_size: %llus\n",
					(unsigned long long)peer_device->d_size);
			capacity = min_not_zero(capacity, peer_device->d_size);
		}
	}
	rcu_read_unlock();

	if (get_ldev_if_state(device, D_ATTACHING)) {
		/* In case we somehow end up here while attaching, but before
		 * we even assigned the ldev, pretend to still be diskless.
		 */
		if (device->ldev != NULL) {
			sector_t local_capacity = drbd_local_max_size(device);

			capacity = min_not_zero(capacity, local_capacity);
		}
		put_ldev(device);
	}

	return capacity != (sector_t)(-1) ? capacity : 0;
}

#ifdef CONFIG_DRBD_FAULT_INJECTION
/* Fault insertion support including random number generator shamelessly
 * stolen from kernel/rcutorture.c */
struct fault_random_state {
	unsigned long state;
	unsigned long count;
};

#define FAULT_RANDOM_MULT 39916801  /* prime */
#define FAULT_RANDOM_ADD	479001701 /* prime */
#define FAULT_RANDOM_REFRESH 10000

/*
 * Crude but fast random-number generator.  Uses a linear congruential
 * generator, with occasional help from get_random_bytes().
 */
static unsigned long
_drbd_fault_random(struct fault_random_state *rsp)
{
	long refresh;

	if (!rsp->count--) {
		get_random_bytes(&refresh, sizeof(refresh));
		rsp->state += refresh;
		rsp->count = FAULT_RANDOM_REFRESH;
	}
	rsp->state = rsp->state * FAULT_RANDOM_MULT + FAULT_RANDOM_ADD;
	return swahw32(rsp->state);
}

static char *
_drbd_fault_str(unsigned int type)
{
	static char *_faults[] = {
		[DRBD_FAULT_MD_WR] = "Meta-data write",
		[DRBD_FAULT_MD_RD] = "Meta-data read",
		[DRBD_FAULT_RS_WR] = "Resync write",
		[DRBD_FAULT_RS_RD] = "Resync read",
		[DRBD_FAULT_DT_WR] = "Data write",
		[DRBD_FAULT_DT_RD] = "Data read",
		[DRBD_FAULT_DT_RA] = "Data read ahead",
		[DRBD_FAULT_BM_ALLOC] = "BM allocation",
		[DRBD_FAULT_AL_EE] = "EE allocation",
		[DRBD_FAULT_RECEIVE] = "receive data corruption",
		[DRBD_FAULT_BIO_TOO_SMALL] = "BIO too small",
	};

	return (type < DRBD_FAULT_MAX) ? _faults[type] : "**Unknown**";
}

unsigned int
_drbd_insert_fault(struct drbd_device *device, unsigned int type)
{
	static struct fault_random_state rrs = {0, 0};

	unsigned int ret = (
		(drbd_fault_devs == 0 ||
			((1 << device->minor) & drbd_fault_devs) != 0) &&
		(((_drbd_fault_random(&rrs) % 100) + 1) <= drbd_fault_rate));

	if (ret) {
		drbd_fault_count++;

		drbd_warn_ratelimit(device, "***Simulating %s failure\n",
				_drbd_fault_str(type));
	}

	return ret;
}
#endif

module_init(drbd_init)
module_exit(drbd_cleanup)

/* For transport layer */
EXPORT_SYMBOL(drbd_destroy_connection);
EXPORT_SYMBOL(drbd_destroy_path);
