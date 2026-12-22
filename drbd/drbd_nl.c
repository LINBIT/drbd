// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 1999-2008, Philipp Reisner <philipp.reisner@linbit.com>.
 * Copyright (C) 2002-2008, Lars Ellenberg <lars.ellenberg@linbit.com>.
 * Copyright (C) 2001-2008, LINBIT Information Technologies GmbH.
 * Copyright (C) 2008, LINBIT HA-Solutions GmbH.
 */

#define pr_fmt(fmt)	KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/umh.h>
#include <linux/drbd.h>
#include <linux/in.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/slab.h>
#include <linux/cpumask.h>
#include <linux/random.h>
#include "drbd_int.h"
#include "drbd_protocol.h"
#include "drbd_req.h"
#include "drbd_state_change.h"
#include "drbd_debugfs.h"
#include "drbd_transport.h"
#include "drbd_dax_pmem.h"
#include <linux/drbd_limits.h>
#include <linux/kthread.h>
#include <linux/security.h>
#include <linux/netlink.h>
#include <net/net_namespace.h>

#include "drbd_meta_data.h"
#include "drbd_legacy_84.h"

atomic_t drbd_genl_seq = ATOMIC_INIT(2); /* two. */

DEFINE_MUTEX(notification_mutex);

/* used bdev_open_by_path, to claim our meta data device(s) */
static char *drbd_m_holder = "Hands off! this is DRBD's meta data device.";

__printf(2, 3)
void drbd_adm_msg(struct drbd_adm_ctx *ctx, const char *fmt, ...)
{
	unsigned int room = sizeof(ctx->msg) - ctx->msg_len;
	va_list args;
	int len;

	/* not even room for an empty string plus its NUL */
	if (room < 2)
		return;
	va_start(args, fmt);
	len = vsnprintf(ctx->msg + ctx->msg_len,
			min_t(unsigned int, room, DRBD_ADM_MSG_MAX), fmt, args);
	va_end(args);
	/* empty text is ignored, as the legacy drbd_msg_put_info did */
	if (len <= 0)
		return;
	/* per-message cap, as the legacy 256-byte reserve */
	if (len >= DRBD_ADM_MSG_MAX)
		len = DRBD_ADM_MSG_MAX - 1;
	if (len + 1 > (int)room) {
		/*
		 * Does not fit into what is left of the buffer: drop the
		 * whole message, just like the -EMSGSIZE of an over-full
		 * reply skb dropped it before.
		 */
		ctx->msg[ctx->msg_len] = '\0';
		return;
	}
	ctx->msg_len += len + 1;
}

static struct drbd_path *first_path(struct drbd_connection *connection)
{
	/* Ideally this function is removed at a later point in time.
	   It was introduced when replacing the single address pair
	   with a list of address pairs (or paths). */

	return list_first_or_null_rcu(&connection->transport.paths, struct drbd_path, list);
}

/*
 * The netlink dialects this module serves. Registered at module init
 * and never removed afterwards, so no locking is needed to walk them.
 */
static const struct drbd_nl_dialect *drbd_nl_dialects[4];
static unsigned int drbd_nl_n_dialects;

int drbd_nl_register_dialect(const struct drbd_nl_dialect *dialect)
{
	if (drbd_nl_n_dialects >= ARRAY_SIZE(drbd_nl_dialects))
		return -ENOSPC;
	drbd_nl_dialects[drbd_nl_n_dialects++] = dialect;
	return 0;
}

/*
 * Resolve the objects the command refers to. On success the members of
 * adm_ctx are valid and NO_ERROR is returned; otherwise the failure is
 * also recorded in adm_ctx->result.
 */
int drbd_adm_ctx_resolve(struct drbd_adm_ctx *adm_ctx, unsigned int flags)
{
	int err;

	if (flags & DRBD_ADM_NEED_PEER_DEVICE)
		flags |= DRBD_ADM_NEED_CONNECTION;
	if (flags & DRBD_ADM_NEED_CONNECTION)
		flags |= DRBD_ADM_NEED_PEER_NODE;
	if (flags & DRBD_ADM_NEED_PEER_NODE)
		flags |= DRBD_ADM_NEED_RESOURCE;

	if (adm_ctx->resource_name) {
		adm_ctx->resource = drbd_find_resource(adm_ctx->resource_name);
		if (adm_ctx->resource)
			kref_debug_get(&adm_ctx->resource->kref_debug, 2);
	}

	rcu_read_lock();
	adm_ctx->device = minor_to_device(adm_ctx->minor);
	if (adm_ctx->device) {
		kref_get(&adm_ctx->device->kref);
		kref_debug_get(&adm_ctx->device->kref_debug, 4);
	}
	rcu_read_unlock();

	if (!adm_ctx->device && (flags & DRBD_ADM_NEED_MINOR)) {
		drbd_adm_msg(adm_ctx, "%s", "unknown minor");
		err = ERR_MINOR_INVALID;
		goto finish;
	}
	if (!adm_ctx->resource && (flags & DRBD_ADM_NEED_RESOURCE)) {
		drbd_adm_msg(adm_ctx, "%s", "unknown resource");
		err = ERR_INVALID_REQUEST;
		if (adm_ctx->resource_name)
			err = ERR_RES_NOT_KNOWN;
		goto finish;
	}
	if (adm_ctx->peer_node_id != PEER_NODE_ID_UNSPECIFIED) {
		/* peer_node_id is unsigned int */
		if (adm_ctx->peer_node_id >= DRBD_NODE_ID_MAX) {
			drbd_adm_msg(adm_ctx, "%s", "peer node id out of range");
			err = ERR_INVALID_REQUEST;
			goto finish;
		}
		if (!adm_ctx->resource) {
			drbd_adm_msg(adm_ctx, "%s", "peer node id given without a resource");
			err = ERR_INVALID_REQUEST;
			goto finish;
		}
		if (adm_ctx->peer_node_id == adm_ctx->resource->res_opts.node_id) {
			drbd_adm_msg(adm_ctx, "%s", "peer node id cannot be my own node id");
			err = ERR_INVALID_REQUEST;
			goto finish;
		}
		adm_ctx->connection = drbd_get_connection_by_node_id(adm_ctx->resource, adm_ctx->peer_node_id);
		if (adm_ctx->connection)
			kref_debug_get(&adm_ctx->connection->kref_debug, 2);
	} else if (flags & DRBD_ADM_NEED_PEER_NODE) {
		drbd_adm_msg(adm_ctx, "%s", "peer node id missing");
		err = ERR_INVALID_REQUEST;
		goto finish;
	}
	if (flags & DRBD_ADM_NEED_CONNECTION) {
		if (!adm_ctx->connection) {
			drbd_adm_msg(adm_ctx, "%s", "unknown connection");
			err = ERR_INVALID_REQUEST;
			goto finish;
		}
	}
	if (flags & DRBD_ADM_NEED_PEER_DEVICE) {
		rcu_read_lock();
		if (adm_ctx->volume != VOLUME_UNSPECIFIED)
			adm_ctx->peer_device =
				idr_find(&adm_ctx->connection->peer_devices,
					 adm_ctx->volume);
		if (!adm_ctx->peer_device) {
			drbd_adm_msg(adm_ctx, "%s", "unknown volume");
			err = ERR_INVALID_REQUEST;
			rcu_read_unlock();
			goto finish;
		}
		if (!adm_ctx->device) {
			adm_ctx->device = adm_ctx->peer_device->device;
			kref_get(&adm_ctx->device->kref);
			kref_debug_get(&adm_ctx->device->kref_debug, 4);
		}
		rcu_read_unlock();
	}

	/* some more paranoia, if the request was over-determined */
	if (adm_ctx->device && adm_ctx->resource &&
	    adm_ctx->device->resource != adm_ctx->resource) {
		pr_warn("request: minor=%u, resource=%s; but that minor belongs to resource %s\n",
				adm_ctx->minor, adm_ctx->resource->name,
				adm_ctx->device->resource->name);
		drbd_adm_msg(adm_ctx, "%s", "minor exists in different resource");
		err = ERR_INVALID_REQUEST;
		goto finish;
	}
	if (adm_ctx->device &&
	    adm_ctx->volume != VOLUME_UNSPECIFIED &&
	    adm_ctx->volume != adm_ctx->device->vnr) {
		pr_warn("request: minor=%u, volume=%u; but that minor is volume %u in %s\n",
				adm_ctx->minor, adm_ctx->volume,
				adm_ctx->device->vnr,
				adm_ctx->device->resource->name);
		drbd_adm_msg(adm_ctx, "%s", "minor exists as different volume");
		err = ERR_INVALID_REQUEST;
		goto finish;
	}
	if (adm_ctx->device && adm_ctx->peer_device &&
	    adm_ctx->resource && adm_ctx->resource->name &&
	    adm_ctx->peer_device->device != adm_ctx->device) {
		drbd_adm_msg(adm_ctx, "%s", "peer_device->device != device");
		pr_warn("request: minor=%u, resource=%s, volume=%u, peer_node=%u; device != peer_device->device\n",
				adm_ctx->minor, adm_ctx->resource->name,
				adm_ctx->device->vnr, adm_ctx->peer_node_id);
		err = ERR_INVALID_REQUEST;
		goto finish;
	}

	/* still, provide adm_ctx->resource always, if possible. */
	if (!adm_ctx->resource) {
		adm_ctx->resource = adm_ctx->device ? adm_ctx->device->resource
			: adm_ctx->connection ? adm_ctx->connection->resource : NULL;
		if (adm_ctx->resource) {
			kref_get(&adm_ctx->resource->kref);
			kref_debug_get(&adm_ctx->resource->kref_debug, 2);
		}
	}
	return NO_ERROR;

finish:
	adm_ctx->result = err;
	return err;
}

/* Drop the references drbd_adm_ctx_resolve() acquired. */
void drbd_adm_ctx_release(struct drbd_adm_ctx *adm_ctx)
{
	if (adm_ctx->device) {
		kref_debug_put(&adm_ctx->device->kref_debug, 4);
		kref_put(&adm_ctx->device->kref, drbd_destroy_device);
	}
	if (adm_ctx->connection) {
		kref_debug_put(&adm_ctx->connection->kref_debug, 2);
		kref_put(&adm_ctx->connection->kref, drbd_destroy_connection);
	}
	if (adm_ctx->resource) {
		kref_debug_put(&adm_ctx->resource->kref_debug, 2);
		kref_put(&adm_ctx->resource->kref, drbd_destroy_resource);
	}
}

static void conn_md_sync(struct drbd_connection *connection)
{
	struct drbd_peer_device *peer_device;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		struct drbd_device *device = peer_device->device;

		kref_get(&device->kref);
		rcu_read_unlock();
		drbd_md_sync_if_dirty(device);
		kref_put(&device->kref, drbd_destroy_device);
		rcu_read_lock();
	}
	rcu_read_unlock();
}

/* Try to figure out where we are happy to become primary.
   This is unsed by the crm-fence-peer mechanism
*/
static u64 up_to_date_nodes(struct drbd_device *device, bool op_is_fence)
{
	struct drbd_resource *resource = device->resource;
	const int my_node_id = resource->res_opts.node_id;
	u64 mask = NODE_MASK(my_node_id);

	if (resource->role[NOW] == R_PRIMARY || op_is_fence) {
		struct drbd_peer_device *peer_device;

		rcu_read_lock();
		for_each_peer_device_rcu(peer_device, device) {
			enum drbd_disk_state pdsk = peer_device->disk_state[NOW];

			if (pdsk == D_UP_TO_DATE)
				mask |= NODE_MASK(peer_device->node_id);
		}
		rcu_read_unlock();
	} else if (device->disk_state[NOW] == D_UP_TO_DATE) {
		struct drbd_peer_md *peer_md = device->ldev->md.peers;
		int node_id;

		rcu_read_lock();
		for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
			struct drbd_peer_device *peer_device;

			if (node_id == my_node_id)
				continue;

			peer_device = peer_device_by_node_id(device, node_id);

			if ((peer_device && peer_device->disk_state[NOW] == D_UP_TO_DATE) ||
			    (test_bit(__MDF_NODE_EXISTS, &peer_md[node_id].flags) &&
			     peer_md[node_id].bitmap_uuid == 0))
				mask |= NODE_MASK(node_id);
		}
		rcu_read_unlock();
	} else {
		mask = 0;
	}

	return mask;
}

/* Buffer to construct the environment of a user-space helper in. */
struct env {
	char *buffer;
	int size, pos;
};

/* Print into an env buffer. */
static __printf(2, 3) int env_print(struct env *env, const char *fmt, ...)
{
	va_list args;
	int pos, ret;

	pos = env->pos;
	if (pos < 0)
		return pos;
	va_start(args, fmt);
	ret = vsnprintf(env->buffer + pos, env->size - pos, fmt, args);
	va_end(args);
	if (ret < 0) {
		env->pos = ret;
		goto out;
	}
	if (ret >= env->size - pos) {
		ret = env->pos = -ENOMEM;
		goto out;
	}
	env->pos += ret + 1;
out:
	return ret;
}

/* Put env variables for an address into an env buffer. */
static void env_print_address(struct env *env, const char *prefix,
			      struct sockaddr_storage *storage)
{
	const char *afs;

	switch (storage->ss_family) {
	case AF_INET6:
		afs = "ipv6";
		env_print(env, "%sADDRESS=%pI6", prefix,
			  &((struct sockaddr_in6 *)storage)->sin6_addr);
		break;
	case AF_INET:
		afs = "ipv4";
		env_print(env, "%sADDRESS=%pI4", prefix,
			  &((struct sockaddr_in *)storage)->sin_addr);
		break;
	default:
		afs = "ssocks";
		env_print(env, "%sADDRESS=%pI4", prefix,
			  &((struct sockaddr_in *)storage)->sin_addr);
	}
	env_print(env, "%sAF=%s", prefix, afs);
}

/* Construct char **envp inside an env buffer. */
static char **make_envp(struct env *env)
{
	char **envp, *b;
	unsigned int n;

	if (env->pos < 0)
		return NULL;
	if (env->pos >= env->size)
		goto out_nomem;
	env->buffer[env->pos++] = 0;
	for (b = env->buffer, n = 1; *b; n++)
		b = strchr(b, 0) + 1;
	if (env->size - env->pos < sizeof(envp) * n)
		goto out_nomem;
	envp = (char **)(env->buffer + env->size) - n;

	for (b = env->buffer; *b; ) {
		*envp++ = b;
		b = strchr(b, 0) + 1;
	}
	*envp++ = NULL;
	return envp - n;

out_nomem:
	env->pos = -ENOMEM;
	return NULL;
}

/* Macro refers to local variables peer_device, device and connection! */
#define magic_printk(level, fmt, args...)				\
	do {								\
		if (peer_device)					\
			drbd_printk(NOLIMIT, level, peer_device, fmt, args);	\
		else if (device)					\
			drbd_printk(NOLIMIT, level, device, fmt, args);	\
		else							\
			drbd_printk(NOLIMIT, level, connection, fmt, args);	\
	} while (0)

static int drbd_khelper(struct drbd_device *device, struct drbd_connection *connection, char *cmd)
{
	struct drbd_resource *resource = device ? device->resource : connection->resource;
	char *argv[] = { drbd_usermode_helper, cmd, resource->name, NULL };
	struct drbd_peer_device *peer_device = NULL;
	struct env env = { .size = PAGE_SIZE };
	char **envp;
	int ret;

enlarge_buffer:
	env.buffer = (char *)__get_free_pages(GFP_NOIO, get_order(env.size));
	if (!env.buffer) {
		ret = -ENOMEM;
		goto out_err;
	}
	env.pos = 0;

	rcu_read_lock();
	env_print(&env, "HOME=/");
	env_print(&env, "TERM=linux");
	env_print(&env, "PATH=/sbin:/usr/sbin:/bin:/usr/bin");
	if (device) {
		env_print(&env, "DRBD_MINOR=%u", device->minor);
		env_print(&env, "DRBD_VOLUME=%u", device->vnr);
		if (get_ldev(device)) {
			struct drbd_disk_conf *disk_conf =
				rcu_dereference(device->ldev->disk_conf);
			env_print(&env, "DRBD_BACKING_DEV=%s",
				  disk_conf->backing_dev);
			put_ldev(device);
		}
	}
	if (connection) {
		struct drbd_path *path;

		rcu_read_lock();
		path = first_path(connection);
		if (path) {
			/* TO BE DELETED */
			env_print_address(&env, "DRBD_MY_", &path->my_addr);
			env_print_address(&env, "DRBD_PEER_", &path->peer_addr);
		}
		rcu_read_unlock();

		env_print(&env, "DRBD_PEER_NODE_ID=%u", connection->peer_node_id);
		env_print(&env, "DRBD_CSTATE=%s", drbd_conn_str(connection->cstate[NOW]));
	}
	if (connection && !device) {
		struct drbd_peer_device *peer_device;
		int vnr;

		idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
			struct drbd_device *device = peer_device->device;

			env_print(&env, "DRBD_MINOR_%u=%u",
				  vnr, peer_device->device->minor);
			if (get_ldev(device)) {
				struct drbd_disk_conf *disk_conf =
					rcu_dereference(device->ldev->disk_conf);
				env_print(&env, "DRBD_BACKING_DEV_%u=%s",
					  vnr, disk_conf->backing_dev);
				put_ldev(device);
			}
		}
	}
	rcu_read_unlock();

	if (strstr(cmd, "fence")) {
		bool op_is_fence = strcmp(cmd, "fence-peer") == 0;
		struct drbd_peer_device *peer_device;
		u64 mask = -1ULL;
		int vnr;

		idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
			struct drbd_device *device = peer_device->device;

			if (get_ldev(device)) {
				u64 m = up_to_date_nodes(device, op_is_fence);

				if (m)
					mask &= m;
				put_ldev(device);
				/* Yes we outright ignore volumes that are not up-to-date
				   on a single node. */
			}
		}
		env_print(&env, "UP_TO_DATE_NODES=0x%08llX", mask);
	}

	envp = make_envp(&env);
	if (!envp) {
		if (env.pos == -ENOMEM) {
			free_pages((unsigned long)env.buffer, get_order(env.size));
			env.size += PAGE_SIZE;
			goto enlarge_buffer;
		}
		ret = env.pos;
		goto out_err;
	}

	if (current == resource->worker.task)
		set_bit(CALLBACK_PENDING, &resource->flags);

	/* The helper may take some time.
	 * write out any unsynced meta data changes now */
	if (device)
		drbd_md_sync_if_dirty(device);
	else if (connection)
		conn_md_sync(connection);

	if (connection && device)
		peer_device = conn_peer_device(connection, device->vnr);

	magic_printk(KERN_INFO, "helper command: %s %s\n", drbd_usermode_helper, cmd);
	notify_helper(NOTIFY_CALL, device, connection, cmd, 0);
	ret = call_usermodehelper(drbd_usermode_helper, argv, envp, UMH_WAIT_PROC);
	if (ret)
		magic_printk(KERN_WARNING,
			     "helper command: %s %s exit code %u (0x%x)\n",
			     drbd_usermode_helper, cmd,
			     (ret >> 8) & 0xff, ret);
	else
		magic_printk(KERN_INFO,
			     "helper command: %s %s exit code 0\n",
			     drbd_usermode_helper, cmd);
	notify_helper(NOTIFY_RESPONSE, device, connection, cmd, ret);

	if (current == resource->worker.task)
		clear_bit(CALLBACK_PENDING, &resource->flags);

	if (ret < 0) /* Ignore any ERRNOs we got. */
		ret = 0;

	free_pages((unsigned long)env.buffer, get_order(env.size));
	return ret;

out_err:
	drbd_err(resource, "Could not call %s user-space helper: error %d"
		 "out of memory\n", cmd, ret);
	return 0;
}

#undef magic_printk

int drbd_maybe_khelper(struct drbd_device *device, struct drbd_connection *connection, char *cmd)
{
	if (strcmp(drbd_usermode_helper, "disabled") == 0)
		return DRBD_UMH_DISABLED;

	return drbd_khelper(device, connection, cmd);
}

static bool initial_states_pending(struct drbd_connection *connection)
{
	struct drbd_peer_device *peer_device;
	int vnr;
	bool pending = false;

	rcu_read_lock();
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		if (test_bit(INITIAL_STATE_SENT, peer_device->flags) &&
		    peer_device->repl_state[NOW] == L_OFF) {
			pending = true;
			break;
		}
	}
	rcu_read_unlock();
	return pending;
}

static bool intentional_diskless(struct drbd_resource *resource)
{
	bool intentional_diskless = true;
	struct drbd_device *device;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		if (!device->device_conf.intentional_diskless) {
			intentional_diskless = false;
			break;
		}
	}
	rcu_read_unlock();

	return intentional_diskless;
}

static bool conn_try_outdate_peer(struct drbd_connection *connection, const char *tag)
{
	struct drbd_resource *resource = connection->resource;
	unsigned long last_reconnect_jif;
	enum drbd_fencing_policy fencing_policy;
	enum drbd_disk_state disk_state;
	char *ex_to_string;
	int r;
	unsigned long irq_flags;

	read_lock_irq(&resource->state_rwlock);
	if (connection->cstate[NOW] >= C_CONNECTED) {
		drbd_err(connection, "Expected cstate < C_CONNECTED\n");
		read_unlock_irq(&resource->state_rwlock);
		return false;
	}

	last_reconnect_jif = connection->last_reconnect_jif;

	disk_state = conn_highest_disk(connection);
	if (disk_state < D_CONSISTENT &&
	    !(disk_state == D_DISKLESS && intentional_diskless(resource))) {
		begin_state_change_locked(resource, CS_VERBOSE | CS_HARD);
		__change_io_susp_fencing(connection, false);
		end_state_change_locked(resource, tag);
		read_unlock_irq(&resource->state_rwlock);
		return false;
	}
	read_unlock_irq(&resource->state_rwlock);

	fencing_policy = connection->fencing_policy;
	if (fencing_policy == FP_DONT_CARE)
		return true;

	r = drbd_maybe_khelper(NULL, connection, "fence-peer");
	if (r == DRBD_UMH_DISABLED)
		return true;

	begin_state_change(resource, &irq_flags, CS_VERBOSE);
	switch ((r>>8) & 0xff) {
	case P_INCONSISTENT: /* peer is inconsistent */
		ex_to_string = "peer is inconsistent or worse";
		__downgrade_peer_disk_states(connection, D_INCONSISTENT);
		break;
	case P_OUTDATED: /* peer got outdated, or was already outdated */
		ex_to_string = "peer was fenced";
		__downgrade_peer_disk_states(connection, D_OUTDATED);
		break;
	case P_DOWN: /* peer was down */
		if (conn_highest_disk(connection) == D_UP_TO_DATE) {
			/* we will(have) create(d) a new UUID anyways... */
			ex_to_string = "peer is unreachable, assumed to be dead";
			__downgrade_peer_disk_states(connection, D_OUTDATED);
		} else {
			ex_to_string = "peer unreachable, doing nothing since disk != UpToDate";
		}
		break;
	case P_PRIMARY: /* Peer is primary, voluntarily outdate myself.
		 * This is useful when an unconnected R_SECONDARY is asked to
		 * become R_PRIMARY, but finds the other peer being active. */
		ex_to_string = "peer is active";
		drbd_warn(connection, "Peer is primary, outdating myself.\n");
		__downgrade_disk_states(resource, D_OUTDATED);
		break;
	case P_FENCING:
		/* THINK: do we need to handle this
		 * like case 4 P_OUTDATED, or more like case 5 P_DOWN? */
		if (fencing_policy != FP_STONITH)
			drbd_err(connection, "fence-peer() = 7 && fencing != Stonith !!!\n");
		ex_to_string = "peer was stonithed";
		__downgrade_peer_disk_states(connection, D_OUTDATED);
		break;
	default:
		/* The script is broken ... */
		drbd_err(connection, "fence-peer helper broken, returned %d\n", (r>>8)&0xff);
		abort_state_change(resource, &irq_flags);
		return false; /* Eventually leave IO frozen */
	}

	drbd_info(connection, "fence-peer helper returned %d (%s)\n",
		  (r>>8) & 0xff, ex_to_string);

	if (connection->cstate[NOW] >= C_CONNECTED ||
	    initial_states_pending(connection)) {
		/* connection re-established; do not fence */
		goto abort;
	}
	if (connection->last_reconnect_jif != last_reconnect_jif) {
		/* In case the connection was established and dropped
		   while the fence-peer handler was running, ignore it */
		drbd_info(connection, "Ignoring fence-peer exit code\n");
		goto abort;
	}

	end_state_change(resource, &irq_flags, tag);

	goto out;
 abort:
	abort_state_change(resource, &irq_flags);
 out:
	return conn_highest_pdsk(connection) <= D_OUTDATED;
}

static int _try_outdate_peer_async(void *data)
{
	struct drbd_connection *connection = (struct drbd_connection *)data;

	conn_try_outdate_peer(connection, "outdate-async");

	kref_debug_put(&connection->kref_debug, 4);
	kref_put(&connection->kref, drbd_destroy_connection);
	return 0;
}

void conn_try_outdate_peer_async(struct drbd_connection *connection)
{
	struct task_struct *opa;

	kref_get(&connection->kref);
	kref_debug_get(&connection->kref_debug, 4);
	/* We may have just sent a signal to this thread
	 * to get it out of some blocking network function.
	 * Clear signals; otherwise kthread_run(), which internally uses
	 * wait_on_completion_killable(), will mistake our pending signal
	 * for a new fatal signal and fail. */
	flush_signals(current);
	opa = kthread_run(_try_outdate_peer_async, connection, "drbd_async_h");
	if (IS_ERR(opa)) {
		drbd_err(connection, "out of mem, failed to invoke fence-peer helper\n");
		kref_debug_put(&connection->kref_debug, 4);
		kref_put(&connection->kref, drbd_destroy_connection);
	}
}

bool barrier_pending(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	bool rv = false;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (READ_ONCE(connection->last_acked_epoch_nr) !=
		    READ_ONCE(connection->send.last_sent_epoch_nr)) {
			rv = true;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

static int count_up_to_date(struct drbd_resource *resource)
{
	struct drbd_device *device;
	int vnr, nr_up_to_date = 0;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		enum drbd_disk_state disk_state = device->disk_state[NOW];

		if (disk_state == D_UP_TO_DATE)
			nr_up_to_date++;
	}
	rcu_read_unlock();
	return nr_up_to_date;
}

static bool reconciliation_ongoing(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;

	for_each_peer_device_rcu(peer_device, device) {
		if (test_bit(RECONCILIATION_RESYNC, peer_device->flags))
			return true;
	}
	return false;
}

static bool any_peer_is_consistent(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;

	for_each_peer_device_rcu(peer_device, device) {
		if (peer_device->disk_state[NOW] == D_CONSISTENT)
			return true;
	}
	return false;
}
/* reconciliation resyncs finished and I know if I am D_UP_TO_DATE or D_OUTDATED */
static bool after_primary_lost_events_settled(struct drbd_resource *resource)
{
	struct drbd_device *device;
	int vnr;

	if (test_bit(TRY_BECOME_UP_TO_DATE_PENDING, &resource->flags))
		return false;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		enum drbd_disk_state disk_state = device->disk_state[NOW];

		if (disk_state == D_CONSISTENT ||
		    any_peer_is_consistent(device) ||
		    (reconciliation_ongoing(device) &&
		     (disk_state == D_OUTDATED || disk_state == D_INCONSISTENT))) {
			rcu_read_unlock();
			return false;
		}
	}
	rcu_read_unlock();
	return true;
}

static long drbd_max_ping_timeout(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	struct drbd_net_conf *nc;
	long ping_timeout = 0;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		nc = rcu_dereference(connection->transport.net_conf);
		ping_timeout = max_t(long, ping_timeout, nc->ping_timeo);
	}
	rcu_read_unlock();

	return ping_timeout;
}

static bool wait_up_to_date(struct drbd_resource *resource)
{
	/*
	 * Adding ping-timeout is necessary to ensure that we do not proceed
	 * while the loss of some connection has not yet been detected. Ideally
	 * we would use the maximum ping timeout from the entire cluster. Since
	 * we do not have that, use the maximum from our connections on a
	 * best-effort basis.
	 */
	long timeout = (resource->res_opts.auto_promote_timeout +
			drbd_max_ping_timeout(resource)) * HZ / 10;
	int initial_up_to_date, up_to_date;

	initial_up_to_date = count_up_to_date(resource);
	wait_event_interruptible_timeout(resource->state_wait,
					 after_primary_lost_events_settled(resource),
					 timeout);
	up_to_date = count_up_to_date(resource);
	return up_to_date > initial_up_to_date;
}

static void set_role_backoff(enum chg_state_flags flags, long timeout)
{
	__set_current_state(flags & CS_NO_SIGNALS ? TASK_UNINTERRUPTIBLE : TASK_INTERRUPTIBLE);
	schedule_timeout(timeout);
}

static void al_promote_begin(struct drbd_resource *resource);
static void al_promote_end(struct drbd_resource *resource);

enum drbd_state_rv
drbd_set_role(struct drbd_resource *resource, enum drbd_role role,
	      enum chg_state_flags flags, const char *tag, struct drbd_adm_ctx *ctx)
{
	struct drbd_device *device;
	int vnr, try = 0;
	const int max_tries = 4;
	enum drbd_state_rv rv = SS_UNKNOWN_ERROR;
	bool retried_ss_two_primaries = false, retried_ss_primary_nop = false;
	const char *err_str = NULL;
	bool force = flags & CS_FORCE_ROLE;
	bool fenced_peers = false;

	flags |= CS_ALREADY_SERIALIZED | CS_DONT_RETRY | CS_WAIT_COMPLETE;

retry:

	if (role == R_PRIMARY) {
		drbd_check_peers(resource);
		wait_up_to_date(resource);
	}
	down(&resource->state_sem);

	if (role == R_PRIMARY)
		al_promote_begin(resource);

	while (try++ < max_tries) {
		if (try == max_tries - 1)
			flags |= CS_VERBOSE;

		kfree(err_str);
		err_str = NULL;
		if (flags & CS_NO_SIGNALS)
			rv = stable_state_change_no_signals(resource,
				change_role(resource, role, flags, tag, &err_str));
		else
			rv = stable_state_change(resource,
				change_role(resource, role, flags, tag, &err_str));

		if (rv == SS_TIMEOUT || rv == SS_CONCURRENT_ST_CHG) {
			long timeout = twopc_retry_timeout(resource, try);
			/* It might be that the receiver tries to start resync, and
			   sleeps on state_sem. Give it up, and retry in a short
			   while */
			up(&resource->state_sem);
			set_role_backoff(flags, timeout);
			goto retry;
		}
		/* in case we first succeeded to outdate,
		 * but now suddenly could establish a connection */
		if (rv == SS_CW_FAILED_BY_PEER && fenced_peers) {
			flags &= ~CS_FP_LOCAL_UP_TO_DATE;
			continue;
		}

		if (rv == SS_NO_UP_TO_DATE_DISK && force && !(flags & CS_FP_LOCAL_UP_TO_DATE)) {
			flags |= CS_FP_LOCAL_UP_TO_DATE;
			continue;
		}

		if (rv == SS_DEVICE_IN_USE && force && !(flags & CS_FS_IGN_OPENERS)) {
			drbd_warn(resource, "forced demotion\n");
			flags |= CS_FS_IGN_OPENERS; /* this sets resource->fail_io[NOW] */
			continue;
		}

		if (rv == SS_NO_UP_TO_DATE_DISK) {
			bool a_disk_became_up_to_date;

			/* need to give up state_sem, see try_become_up_to_date(); */
			up(&resource->state_sem);
			drbd_flush_workqueue(&resource->work);
			a_disk_became_up_to_date = wait_up_to_date(resource);
			down(&resource->state_sem);
			if (a_disk_became_up_to_date)
				continue;
			/* fall through into possible fence-peer or even force cases */
		}

		if (rv == SS_NO_UP_TO_DATE_DISK && !(flags & CS_FP_LOCAL_UP_TO_DATE)) {
			struct drbd_connection *connection;
			bool any_fencing_failed = false;
			u64 im;

			fenced_peers = false;
			up(&resource->state_sem); /* Allow connect while fencing */
			for_each_connection_ref(connection, im, resource) {
				struct drbd_peer_device *peer_device;
				int vnr;

				if (conn_highest_pdsk(connection) != D_UNKNOWN)
					continue;

				idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
					struct drbd_device *device = peer_device->device;

					if (device->disk_state[NOW] != D_CONSISTENT)
						continue;

					if (conn_try_outdate_peer(connection, tag))
						fenced_peers = true;
					else
						any_fencing_failed = true;
				}
			}
			down(&resource->state_sem);
			if (fenced_peers && !any_fencing_failed) {
				flags |= CS_FP_LOCAL_UP_TO_DATE;
				continue;
			}
		}

		/* In case the disk is Consistent and fencing is enabled, and fencing did not work
		 * but the user forces promote..., try it pretending we fenced the peers */
		if (rv == SS_PRIMARY_NOP && force &&
		    (flags & CS_FP_LOCAL_UP_TO_DATE) && !(flags & CS_FP_OUTDATE_PEERS)) {
			flags |= CS_FP_OUTDATE_PEERS;
			continue;
		}

		if (rv == SS_NO_QUORUM && force && !(flags & CS_FP_OUTDATE_PEERS)) {
			flags |= CS_FP_OUTDATE_PEERS;
			continue;
		}

		if (rv == SS_NOTHING_TO_DO)
			goto out;
		if (rv == SS_PRIMARY_NOP && !retried_ss_primary_nop) {
			struct drbd_connection *connection;
			u64 im;

			retried_ss_primary_nop = true;

			up(&resource->state_sem); /* Allow connect while fencing */
			for_each_connection_ref(connection, im, resource) {
				bool outdated_peer = conn_try_outdate_peer(connection, tag);

				if (!outdated_peer && force) {
					drbd_warn(connection, "Forced into split brain situation!\n");
					flags |= CS_FP_LOCAL_UP_TO_DATE;
				}
			}
			down(&resource->state_sem);
			continue;
		}

		if (rv == SS_TWO_PRIMARIES && !retried_ss_two_primaries) {
			struct drbd_connection *connection;
			struct drbd_net_conf *nc;
			int timeout = 0;

			retried_ss_two_primaries = true;

			/*
			 * Catch the case where we discover that the other
			 * primary has died soon after the state change
			 * failure: retry once after a short timeout.
			 */

			rcu_read_lock();
			for_each_connection_rcu(connection, resource) {
				nc = rcu_dereference(connection->transport.net_conf);
				if (nc && nc->ping_timeo > timeout)
					timeout = nc->ping_timeo;
			}
			rcu_read_unlock();
			timeout = timeout * HZ / 10;
			if (timeout == 0)
				timeout = 1;

			up(&resource->state_sem);
			set_role_backoff(flags, timeout);
			goto retry;
		}

		break;
	}

	if (rv < SS_SUCCESS)
		goto out;

	if (force) {
		if (flags & CS_FP_LOCAL_UP_TO_DATE)
			drbd_warn(resource, "Forced to consider local data as UpToDate!\n");
		if (flags & CS_FP_OUTDATE_PEERS)
			drbd_warn(resource, "Forced to consider peers as Outdated!\n");
	}

	if (role == R_SECONDARY) {
		idr_for_each_entry(&resource->devices, device, vnr) {
			if (get_ldev(device)) {
				device->ldev->md.current_uuid &= ~UUID_PRIMARY;
				put_ldev(device);
			}
		}
	} else {
		struct drbd_connection *connection;

		rcu_read_lock();
		for_each_connection_rcu(connection, resource)
			clear_bit(CONN_DISCARD_MY_DATA, &connection->flags);
		rcu_read_unlock();

		idr_for_each_entry(&resource->devices, device, vnr) {
			if (flags & CS_FP_LOCAL_UP_TO_DATE) {
				enum drbd_mint_outcome outcome;
				bool through_executor;

				/* gen-rotate reason: OTHER (admin force-primary).
				 * This generation is the promotion's own and is
				 * owed whether or not an obligation is armed;
				 * where it is also the obligation's mint, its
				 * outcome decides.
				 */
				through_executor = drbd_gen_obligation_mint_start(device);
				outcome = drbd_uuid_new_current(device, true);
				if (through_executor) {
					drbd_gen_obligation_mint_done(device, outcome);
					wake_up(&device->misc_wait);
				}
			}
		}
	}

	idr_for_each_entry(&resource->devices, device, vnr) {
		struct drbd_peer_device *peer_device;
		u64 im;

		for_each_peer_device_ref(peer_device, im, device) {
			/* writeout of activity log covered areas of the bitmap
			 * to stable storage done in after state change already */

			if (peer_device->connection->cstate[NOW] == C_CONNECTED) {
				/* if this was forced, we should consider sync */
				if (flags & CS_FP_LOCAL_UP_TO_DATE) {
					drbd_send_uuids(peer_device, 0, 0);
					set_bit(CONSIDER_RESYNC, peer_device->flags);
				}
				drbd_send_current_state(peer_device);
			}
		}
	}

	idr_for_each_entry(&resource->devices, device, vnr) {
		drbd_md_sync_if_dirty(device);
		if (!resource->res_opts.auto_promote && role == R_PRIMARY)
			kobject_uevent(&disk_to_dev(device->vdisk)->kobj, KOBJ_CHANGE);
	}

out:
	if (role == R_PRIMARY)
		al_promote_end(resource);
	up(&resource->state_sem);
	if (err_str) {
		drbd_err(resource, "%s", err_str);
		if (ctx)
			drbd_adm_msg(ctx, "%s", err_str);
		kfree(err_str);
	}
	return rv;
}

/* suggested buffer size: 128 byte */
void youngest_and_oldest_opener_to_str(struct drbd_device *device, char *buf, size_t len)
{
	struct timespec64 ts;
	struct tm tm;
	struct opener *first;
	struct opener *last;
	int cnt;

	buf[0] = '\0';
	/* Do we have opener information? */
	if (!device->open_cnt)
		return;
	cnt = snprintf(buf, len, " open_cnt:%d", device->open_cnt);
	if (cnt > 0 && cnt < len) {
		buf += cnt;
		len -= cnt;
	} else
		return;
	spin_lock(&device->openers_lock);
	if (!list_empty(&device->openers)) {
		first = list_first_entry(&device->openers, struct opener, list);
		ts = ktime_to_timespec64(first->opened);
		time64_to_tm(ts.tv_sec, -sys_tz.tz_minuteswest * 60, &tm);
		cnt = snprintf(buf, len, " [%s:%d:%04ld-%02d-%02d_%02d:%02d:%02d.%03ld]",
			      first->comm, first->pid,
			      tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
			      tm.tm_hour, tm.tm_min, tm.tm_sec, ts.tv_nsec / NSEC_PER_MSEC);
		last = list_last_entry(&device->openers, struct opener, list);
		if (cnt > 0 && cnt < len && last != first) {
			/* append, overwriting the previously added ']' */
			buf += cnt-1;
			len -= cnt-1;
			ts = ktime_to_timespec64(last->opened);
			time64_to_tm(ts.tv_sec, -sys_tz.tz_minuteswest * 60, &tm);
			snprintf(buf, len, "%s%s:%d:%04ld-%02d-%02d_%02d:%02d:%02d.%03ld]",
			      device->open_cnt > 2 ? ", ..., " : ", ",
			      last->comm, last->pid,
			      tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
			      tm.tm_hour, tm.tm_min, tm.tm_sec, ts.tv_nsec / NSEC_PER_MSEC);
		}
	}
	spin_unlock(&device->openers_lock);
}

static int put_device_opener_info(struct drbd_device *device, struct drbd_adm_ctx *ctx)
{
	struct timespec64 ts;
	struct opener *o;
	struct tm tm;
	int cnt = 0;
	char *dotdotdot = "";

	spin_lock(&device->openers_lock);
	if (!device->open_cnt) {
		spin_unlock(&device->openers_lock);
		return cnt;
	}
	drbd_adm_msg(ctx,
		"/dev/drbd%d open_cnt:%d, writable:%d; list of openers follows",
		device->minor, device->open_cnt, device->writable);
	list_for_each_entry(o, &device->openers, list) {
		ts = ktime_to_timespec64(o->opened);
		time64_to_tm(ts.tv_sec, -sys_tz.tz_minuteswest * 60, &tm);

		if (++cnt >= 10 && !list_is_last(&o->list, &device->openers)) {
			o = list_last_entry(&device->openers, struct opener, list);
			dotdotdot = "[...]\n";
		}
		drbd_adm_msg(ctx,
			"%sdrbd%d opened by %s (pid %d) at %04ld-%02d-%02d %02d:%02d:%02d.%03ld",
			dotdotdot,
			device->minor, o->comm, o->pid,
			tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
			tm.tm_hour, tm.tm_min, tm.tm_sec,
			ts.tv_nsec / NSEC_PER_MSEC);
	}
	spin_unlock(&device->openers_lock);
	return cnt;
}

static void opener_info(struct drbd_resource *resource,
			struct drbd_adm_ctx *ctx,
			enum drbd_state_rv rv)
{
	struct drbd_device *device;
	int i;

	if (rv != SS_DEVICE_IN_USE && rv != SS_NO_UP_TO_DATE_DISK)
		return;

	idr_for_each_entry(&resource->devices, device, i)
		put_device_opener_info(device, ctx);
}

/* Report the failure of a dialect overlay callback. */
static void drbd_adm_msg_overlay_error(struct drbd_adm_ctx *ctx, int err)
{
	const char *txt =
		err == -ENOMSG ? "required attribute missing" :
		err == -EEXIST ? "can not change invariant setting" :
		"invalid attribute value";

	drbd_adm_msg(ctx, "%s", txt);
}

static int drbd_adm_set_role(struct drbd_adm_ctx *adm_ctx, enum drbd_role new_role)
{
	struct drbd_resource *resource;
	struct drbd_set_role_parms parms;
	enum drbd_state_rv rv;
	enum drbd_ret_code retcode = NO_ERROR;
	int err;

	resource = adm_ctx->resource;
	memset(&parms, 0, sizeof(parms));
	if (adm_ctx->d->has_set(adm_ctx, DRBD_NL_SET_SET_ROLE_PARMS)) {
		err = drbd_adm_overlay_set_role_parms(adm_ctx, &parms);
		if (err) {
			retcode = ERR_MANDATORY_TAG;
			drbd_adm_msg_overlay_error(adm_ctx, err);
			goto out;
		}
	}
	if (mutex_lock_interruptible(&resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}

	if (new_role == R_PRIMARY)
		set_bit(EXPLICIT_PRIMARY, &resource->flags);

	rv = drbd_set_role(resource,
				new_role,
				parms.force ? CS_FORCE_ROLE : 0,
				new_role == R_PRIMARY ? "primary" : "secondary",
				adm_ctx);

	if (resource->role[NOW] != R_PRIMARY)
		clear_bit(EXPLICIT_PRIMARY, &resource->flags);

	if (rv == SS_DEVICE_IN_USE)
		opener_info(resource, adm_ctx, rv);

	mutex_unlock(&resource->adm_mutex);
	retcode = (enum drbd_ret_code)rv;
out:
	adm_ctx->result = retcode;
	return 0;
}

int drbd_adm_primary(struct drbd_adm_ctx *adm_ctx)
{
	return drbd_adm_set_role(adm_ctx, R_PRIMARY);
}

int drbd_adm_secondary(struct drbd_adm_ctx *adm_ctx)
{
	return drbd_adm_set_role(adm_ctx, R_SECONDARY);
}

u64 drbd_capacity_to_on_disk_bm_sect(u64 capacity_sect, const struct drbd_md *md)
{
	u64 bits, bytes;

	/* round up storage sectors to full "bitmap sectors per bit", then
	 * convert to number of bits needed, and round that up to 64bit words
	 * to ease interoperability between 32bit and 64bit architectures.
	 */
	bits = ALIGN(sect_to_bit(
			ALIGN(capacity_sect, sect_per_bit(md->bm_block_shift)),
			md->bm_block_shift), 64);

	/* convert to bytes, multiply by number of peers,
	 * and, because we do all our meta data IO in 4k blocks,
	 * round up to full 4k
	 */
	bytes = ALIGN(bits / 8 * md->max_peers, 4096);

	/* convert to number of sectors */
	return bytes >> 9;
}

/* Initializes the md.*_offset members, so we are able to find
 * the on disk meta data.
 *
 * We currently have two possible layouts:
 * external:
 *   |----------- md_size_sect ------------------|
 *   [ 4k superblock ][ activity log ][  Bitmap  ]
 *   | al_offset == 8 |
 *   | bm_offset = al_offset + X      |
 *  ==> bitmap sectors = md_size_sect - bm_offset
 *
 * internal:
 *            |----------- md_size_sect ------------------|
 * [data.....][  Bitmap  ][ activity log ][ 4k superblock ]
 *                        | al_offset < 0 |
 *            | bm_offset = al_offset - Y |
 *  ==> bitmap sectors = Y = al_offset - bm_offset
 *
 *  Activity log size used to be fixed 32kB,
 *  but is actually al_stripes * al_stripe_size_4k.
 */
void drbd_md_set_sector_offsets(struct drbd_backing_dev *bdev)
{
	sector_t md_size_sect = 0;
	unsigned int al_size_sect = bdev->md.al_size_4k * 8;

	bdev->md.md_offset = drbd_md_ss(bdev);

	switch (bdev->md.meta_dev_idx) {
	default:
		/* v07 style fixed size indexed meta data */
		/* FIXME we should drop support for this! */
		bdev->md.md_size_sect = (128 << 20 >> 9);
		bdev->md.al_offset = (4096 >> 9);
		bdev->md.bm_offset = (4096 >> 9) + al_size_sect;
		break;
	case DRBD_MD_INDEX_FLEX_EXT:
		/* just occupy the full device; unit: sectors */
		bdev->md.md_size_sect = drbd_get_capacity(bdev->md_bdev);
		bdev->md.al_offset = (4096 >> 9);
		bdev->md.bm_offset = (4096 >> 9) + al_size_sect;
		break;
	case DRBD_MD_INDEX_INTERNAL:
	case DRBD_MD_INDEX_FLEX_INT:
		bdev->md.al_offset = -al_size_sect;

		/* enough bitmap to cover the storage,
		 * plus the "drbd meta data super block",
		 * and the activity log; */
		md_size_sect = drbd_capacity_to_on_disk_bm_sect(
				drbd_get_capacity(bdev->backing_bdev),
				&bdev->md)
			+ (4096 >> 9) + al_size_sect;

		bdev->md.md_size_sect = md_size_sect;
		/* bitmap offset is adjusted by 'super' block size */
		bdev->md.bm_offset   = -md_size_sect + (4096 >> 9);
		break;
	}
}

/* input size is expected to be in KB */
char *ppsize(char *buf, unsigned long long size)
{
	/* Needs 9 bytes at max including trailing NUL:
	 * -1ULL ==> "16384 EB" */
	static char units[] = { 'K', 'M', 'G', 'T', 'P', 'E' };
	int base = 0;

	while (size >= 10000 && base < sizeof(units)-1) {
		/* shift + round */
		size = (size >> 10) + !!(size & (1<<9));
		base++;
	}
	sprintf(buf, "%u %cB", (unsigned int)size, units[base]);

	return buf;
}

/* Not for the receiver: a write it waits for may complete only in its own
 * conn_disconnect(). The receiver uses drbd_suspend_io_receiver().
 */
/* Note these are not to be confused with
 * drbd_nl_suspend_io_doit/drbd_nl_resume_io_doit,
 * which are (sub) state changes triggered by admin (drbdsetup),
 * and can be long lived.
 * This changes an device->flag, is triggered by drbd internals,
 * and should be short-lived. */
/* It needs to be a counter, since multiple threads might
   independently suspend and resume IO. */
static bool ap_bio_drained(struct drbd_device *device, enum suspend_scope ss)
{
	return drbd_suspended(device) ||
	       atomic_read(&device->ap_bio_cnt[WRITE]) +
	       (ss == READ_AND_WRITE ? atomic_read(&device->ap_bio_cnt[READ]) : 0) == 0;
}

void __drbd_suspend_io(struct drbd_device *device)
{
	atomic_inc(&device->suspend_cnt);
	/* Order the suspend_cnt store before the ap_bio_cnt load in the
	 * caller's wait condition. Pairs with the cmpxchg + suspend_cnt
	 * re-check in inc_ap_bio_cond(): a submitter that increments
	 * ap_bio_cnt after we raised suspend_cnt is guaranteed to observe
	 * suspend_cnt and roll back, or we observe its increment and wait.
	 */
	smp_mb__after_atomic();
}

void drbd_suspend_io(struct drbd_device *device, enum suspend_scope ss)
{
	__drbd_suspend_io(device);
	wait_event(device->misc_wait, ap_bio_drained(device, ss));
}

/* Returns -ECONNABORTED, with the suspension released, once the receiver's
 * connection goes down: only that receiver can then complete the writes.
 */
int drbd_suspend_io_receiver(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_connection *connection = peer_device->connection;
	bool drained;

	__drbd_suspend_io(device);
	/* Do not test ap_bio_drained() again after the wait: a writer that
	 * raced with the suspend raises ap_bio_cnt briefly before it rolls back.
	 */
	wait_event(device->misc_wait,
		   (drained = ap_bio_drained(device, WRITE_ONLY)) ||
		   READ_ONCE(connection->cstate[NOW]) < C_CONNECTING);
	if (drained)
		return 0;

	drbd_resume_io(device);
	drbd_warn(peer_device, "Connection lost while waiting for application writes\n");
	return -ECONNABORTED;
}

/* For a suspend taken with __drbd_suspend_io(); the caller still owns it
 * when this returns, drained or not.
 */
bool drbd_wait_io_drained(struct drbd_device *device, enum suspend_scope ss, long timeout)
{
	return wait_event_timeout(device->misc_wait, ap_bio_drained(device, ss), timeout) > 0;
}

void drbd_resume_io(struct drbd_device *device)
{
	if (atomic_dec_and_test(&device->suspend_cnt))
		wake_up(&device->misc_wait);
}

int drbd_suspend_io_interruptible(struct drbd_device *device, enum suspend_scope ss)
{
	int ret;

	__drbd_suspend_io(device);
	ret = wait_event_interruptible(device->misc_wait, ap_bio_drained(device, ss));
	if (ret)
		drbd_resume_io(device);
	return ret;
}

/**
 * effective_disk_size_determined()  -  is the effective disk size "fixed" already?
 * @device: DRBD device.
 *
 * When a device is configured in a cluster, the size of the replicated disk is
 * determined by the minimum size of the disks on all nodes.  Additional nodes
 * can be added, and this can still change the effective size of the replicated
 * disk.
 *
 * When the disk on any node becomes D_UP_TO_DATE, the effective disk size
 * becomes "fixed".  It is written to the metadata so that it will not be
 * forgotten across node restarts.  Further nodes can only be added if their
 * disks are big enough.
 */
static bool effective_disk_size_determined(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool rv = false;

	if (device->ldev->md.effective_size != 0)
		return true;
	if (device->disk_state[NOW] == D_UP_TO_DATE)
		return true;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (peer_device->disk_state[NOW] == D_UP_TO_DATE) {
			rv = true;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

void drbd_set_my_capacity(struct drbd_device *device, sector_t size)
{
	char ppb[10];

	set_capacity_and_notify(device->vdisk, size);

	drbd_info(device, "size = %s (%llu KB)\n",
		ppsize(ppb, size>>1), (unsigned long long)size>>1);
}

/* The old meta data area became data area, and no resync covers it. Zero it, so
 * that all peers hold the same bytes there; failing that, mark it out of sync.
 */
static void drbd_zero_old_md_area(struct drbd_device *device, sector_t start, sector_t end)
{
	const int my_node_id = device->resource->res_opts.node_id;
	struct drbd_md *md = &device->ldev->md;
	struct drbd_bitmap *bm = device->bitmap;
	int node_id, bitmap_index, err;

	if (can_do_reliable_discards(device))
		err = drbd_issue_discard_or_zero_out(device, start, end - start, EE_TRIM);
	else
		err = blkdev_issue_zeroout(device->ldev->backing_bdev, start, end - start,
					   GFP_NOIO, 0);
	if (!err)
		return;

	drbd_err(device, "Failed to zero the old meta data area at sector %llu (%llu sectors), marking it out of sync\n",
		 (unsigned long long)start, (unsigned long long)(end - start));
	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		if (node_id == my_node_id)
			continue;
		bitmap_index = md->peers[node_id].bitmap_index;
		if (bitmap_index == -1)
			continue;
		_drbd_bm_set_many_bits(device, bitmap_index,
				       bm_sect_to_bit(bm, start), bm_sect_to_bit(bm, end - 1));
	}
	drbd_bm_write(device, NULL);
}

/*
 * drbd_determine_dev_size() -  Sets the right device size obeying all constraints
 * @device:	DRBD device.
 *
 * You should call drbd_md_sync() after calling this function.
 */
enum determine_dev_size
drbd_determine_dev_size(struct drbd_device *device, sector_t peer_current_size,
			enum dds_flags flags, struct drbd_resize_parms *rs)
{
	struct md_offsets_and_sizes {
		u64 effective_size;
		u64 md_offset;
		s32 al_offset;
		s32 bm_offset;
		u32 md_size_sect;

		u32 al_stripes;
		u32 al_stripe_size_4k;
	} prev;
	sector_t u_size, size, prev_size;
	struct drbd_md *md = &device->ldev->md;
	void *buffer;

	int md_moved, la_size_changed;
	enum determine_dev_size rv = DS_UNCHANGED;

	/* We may change the on-disk offsets of our meta data below.  Lock out
	 * anything that may cause meta data IO, to avoid acting on incomplete
	 * layout changes or scribbling over meta data that is in the process
	 * of being moved.
	 *
	 * Move is not exactly correct, btw, currently we have all our meta
	 * data in core memory, to "move" it we just write it all out, there
	 * are no reads. */
	__drbd_suspend_io(device);
	/* A receiver completes requests pending on its peer, so it must not wait for
	 * them. The resize 2PC already waited, bounded, for I/O to drain.
	 */
	if (!(flags & DDSF_NO_IO_DRAIN) && !test_bit(TWOPC_IO_SUSPENDED, &device->flags))
		wait_event(device->misc_wait, ap_bio_drained(device, READ_AND_WRITE));

	/* Take the AL transaction lock before the md_buffer to avoid an
	 * AB-BA deadlock against al_write_transaction().
	 */
	wait_event(device->al_wait, drbd_al_try_lock_for_transaction(device));

	/* Take the bitmap lock before md_buffer. Whole-bitmap operations
	 * (drbd_bitmap_io()/w_bitmap_io()) hold the bitmap lock while their
	 * io_fn acquires md_buffer via drbd_md_sync().
	 */
	if (device->bitmap)
		drbd_bm_lock(device, __func__, BM_LOCK_ALL);

	buffer = drbd_md_get_buffer(device, __func__); /* Lock meta-data IO */
	if (!buffer) {
		if (device->bitmap)
			drbd_bm_unlock(device);
		lc_unlock(device->act_log);
		wake_up(&device->al_wait);
		drbd_resume_io(device);
		return DS_ERROR;
	}

	/* remember current offset and sizes */
	prev.effective_size = md->effective_size;
	prev.md_offset = md->md_offset;
	prev.al_offset = md->al_offset;
	prev.bm_offset = md->bm_offset;
	prev.md_size_sect = md->md_size_sect;
	prev.al_stripes = md->al_stripes;
	prev.al_stripe_size_4k = md->al_stripe_size_4k;
	prev_size = get_capacity(device->vdisk);

	/* We do some synchronous IO below, which may take some time.
	 * Clear the timer, to avoid scary "timer expired!" messages,
	 * "Superblock" is written out at least twice below, anyways.
	 */
	timer_delete(&device->md_sync_timer);

	if (rs) {
		/* rs is non NULL if we should change the AL layout only */
		md->al_stripes = rs->al_stripes;
		md->al_stripe_size_4k = rs->al_stripe_size / 4;
		md->al_size_4k = (u64)rs->al_stripes * rs->al_stripe_size / 4;
	}

	drbd_md_set_sector_offsets(device->ldev);

	rcu_read_lock();
	u_size = rcu_dereference(device->ldev->disk_conf)->disk_size;
	rcu_read_unlock();
	if (flags & DDSF_2PC) {
		/* Take the size the transaction agreed on.  Deriving it again
		 * here would use this node's own view of who takes part, which
		 * is short of the initiator's, so a node that can not see the
		 * whole cluster would refuse a size everyone agreed to.
		 */
		size = peer_current_size;
		/* This node answered the prepare with its limit; a commit
		 * beyond it would put the meta data inside the device.
		 */
		if (size > drbd_get_max_capacity(device, device->ldev, false)) {
			drbd_err(device, "Committed size %llus exceeds the backing device\n",
				 (unsigned long long)size);
			rv = DS_ERROR_SPACE_MD;
			goto err_out;
		}
	} else {
		size = drbd_new_dev_size(device, 0, u_size, flags);
	}

	if (size < prev.effective_size) {
		if (rs && u_size == 0) {
			/* Remove "rs &&" later. This check should always be active, but
			   right now the receiver expects the permissive behavior */
			drbd_warn(device, "Implicit shrink not allowed. "
				 "Use --size=%llus for explicit shrink.\n",
				 (unsigned long long)size);
			rv = DS_ERROR_SHRINK;
		}
		if (u_size > size)
			rv = DS_ERROR_SPACE_MD;
		if (rv != DS_UNCHANGED)
			goto err_out;
	}

	if (get_capacity(device->vdisk) != size ||
	    (device->bitmap && drbd_bm_capacity(device) != size)) {
		sector_t bm_capacity = device->bitmap ? drbd_bm_capacity(device) : 0;
		int err = 0;

		if (device->bitmap)
			err = drbd_bm_resize(device, device->bitmap, size,
					     !(flags & DDSF_NO_RESYNC));
		/* Without DDSF_NO_RESYNC the resize has set the new area in
		 * every slot. Otherwise the new area is unknown data to a
		 * backup made before.
		 */
		if (!err && device->bitmap && size > bm_capacity && (flags & DDSF_NO_RESYNC)) {
			struct drbd_bitmap *bm = device->bitmap;
			int cbt_index = drbd_cbt_bitmap_index(device->ldev);

			if (cbt_index != -1)
				_drbd_bm_set_many_bits(device, cbt_index,
						       bm_sect_to_bit(bm, bm_capacity), -1UL);
		}
		if (unlikely(err)) {
			/* currently there is only one error: ENOMEM! */
			size = drbd_bm_capacity(device);
			if (size == 0) {
				drbd_err(device, "OUT OF MEMORY! "
				    "Could not allocate bitmap!\n");
			} else {
				drbd_err(device, "BM resizing failed. "
				    "Leaving size unchanged\n");
			}
			rv = DS_ERROR;
		} else {
			/* racy, see comments above. */
			drbd_set_my_capacity(device, size);
			if (effective_disk_size_determined(device)
			&& md->effective_size != size) {
				char ppb[10];

				drbd_info(device, "persisting effective size = %s (%llu KB)\n",
					ppsize(ppb, size >> 1),
					(unsigned long long)size >> 1);
				md->effective_size = size;
			}
		}
	}
	if (rv <= DS_ERROR)
		goto err_out;

	la_size_changed = (prev.effective_size != md->effective_size);

	md_moved = prev.md_offset    != md->md_offset
		|| prev.md_size_sect != md->md_size_sect;

	if (la_size_changed || md_moved || rs) {
		int i;
		bool prev_al_disabled = 0;
		u32 prev_peer_full_sync = 0;

		if (drbd_md_dax_active(device->ldev)) {
			if (drbd_dax_map(device->ldev)) {
				drbd_err(device, "Could not remap DAX; aborting resize\n");
				goto err_out;
			}
		}

		/* mark current on-disk bitmap and activity log as unreliable */
		prev_al_disabled = !!(md->flags & MDF_AL_DISABLED);
		md->flags |= MDF_AL_DISABLED;
		for (i = 0; i < DRBD_PEERS_MAX; i++) {
			if (test_and_set_bit(__MDF_PEER_FULL_SYNC, &md->peers[i].flags))
				prev_peer_full_sync |= 1 << i;
		}
		drbd_md_write(device, buffer);
		/* The writes below may overwrite the old meta data area. The new
		 * superblock must be stable first, also with md-flushes disabled.
		 */
		if (md_moved && drbd_md_flush_backing_dev(device))
			drbd_handle_io_error(device, DRBD_META_IO_ERROR);

		drbd_al_initialize(device, buffer);

		drbd_info(device, "Writing the whole bitmap, %s\n",
			 la_size_changed && md_moved ? "size changed and md moved" :
			 la_size_changed ? "size changed" : "md moved");
		/* The in-memory bitmap is correct at this point: callers load it
		 * from disk before invoking drbd_determine_dev_size(), and
		 * drbd_bm_resize() above has marked the grown region dirty when
		 * set_new_bits was true.  Write it to disk to update la_size and
		 * persist any resync markers for the newly grown region.
		 *
		 * The bitmap lock is already held and IO is suspended, so call
		 * the io_fn directly instead of going through drbd_bitmap_io().
		 */
		if (device->bitmap) {
			if (md_moved)
				drbd_bm_write_all(device, NULL);
			else
				drbd_bm_write(device, NULL);
		}

		/* on-disk bitmap and activity log is authoritative again
		 * (unless there was an IO error meanwhile...) */
		if (!prev_al_disabled)
			md->flags &= ~MDF_AL_DISABLED;
		for (i = 0; i < DRBD_PEERS_MAX; i++) {
			if (0 == (prev_peer_full_sync & (1 << i)))
				clear_bit(__MDF_PEER_FULL_SYNC, &md->peers[i].flags);
		}
		drbd_md_write(device, buffer);

		/* Only after the new meta data is on disk: until then, the old
		 * area is the only copy.
		 */
		if (md_moved && (flags & DDSF_NO_RESYNC) &&
		    (md->meta_dev_idx == DRBD_MD_INDEX_INTERNAL ||
		     md->meta_dev_idx == DRBD_MD_INDEX_FLEX_INT)) {
			sector_t start = max_t(sector_t, prev.md_offset + prev.bm_offset,
					       prev_size);
			sector_t end = min_t(sector_t, prev.md_offset + (4096 >> 9), size);

			if (start < end)
				drbd_zero_old_md_area(device, start, end);
		}

		if (rs)
			drbd_info(device, "Changed AL layout to al-stripes = %d, al-stripe-size-kB = %d\n",
				 md->al_stripes, md->al_stripe_size_4k * 4);
	}

	if (size > prev_size)
		rv = prev_size ? DS_GREW : DS_GREW_FROM_ZERO;
	if (size < prev_size)
		rv = DS_SHRUNK;

	if (0) {
err_out:
		/* restore previous offset and sizes */
		md->effective_size = prev.effective_size;
		md->md_offset = prev.md_offset;
		md->al_offset = prev.al_offset;
		md->bm_offset = prev.bm_offset;
		md->md_size_sect = prev.md_size_sect;
		md->al_stripes = prev.al_stripes;
		md->al_stripe_size_4k = prev.al_stripe_size_4k;
		md->al_size_4k = (u64)prev.al_stripes * prev.al_stripe_size_4k;
	}
	drbd_md_put_buffer(device);
	if (device->bitmap)
		drbd_bm_unlock(device);
	lc_unlock(device->act_log);
	wake_up(&device->al_wait);
	drbd_resume_io(device);

	return rv;
}

/**
 * get_max_agreeable_size()
 * @device: DRBD device
 * @max: Pointer to store the maximum agreeable size in
 * @twopc_reachable_nodes: Bitmap of reachable nodes from two-phase-commit reply
 *
 * Check if all peer devices that have bitmap slots assigned in the metadata
 * are connected.
 */
static bool get_max_agreeable_size(struct drbd_device *device, uint64_t *max,
		uint64_t twopc_reachable_nodes)
{
	int node_id;
	bool all_known;

	all_known = true;
	rcu_read_lock();
	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_md *peer_md = &device->ldev->md.peers[node_id];
		struct drbd_peer_device *peer_device;

		if (device->ldev->md.node_id == node_id) {
			dynamic_drbd_dbg(device, "my node_id: %u\n", node_id);
			continue; /* skip myself... */
		}
		/* peer_device may be NULL if we don't have a connection to that node. */
		peer_device = peer_device_by_node_id(device, node_id);
		if (twopc_reachable_nodes & NODE_MASK(node_id)) {
			uint64_t size = device->resource->twopc_reply.max_possible_size;

			/* That is the minimum over all of them.  Prefer the
			 * answer this peer gave us itself, where TWOPC_YES says
			 * it belongs to this transaction; a relay answers with
			 * the minimum over the nodes behind it, so neither is
			 * above what the peer can do.  A cache pinned below a
			 * peer's own maximum keeps the cluster from growing
			 * into it: P_SIZES advertises the minimum over these.
			 */
			if (peer_device &&
			    test_bit(TWOPC_YES, &peer_device->connection->flags) &&
			    peer_device->max_size > size)
				size = peer_device->max_size;

			dynamic_drbd_dbg(device, "node_id: %u, twopc YES for max_size: %llu\n",
					node_id, (unsigned long long)size);

			/* Update our cached information, they said "yes".
			 * Note:
			 * d_size == 0 indicates diskless peer, or not directly
			 * connected.  It will be ignored by the min_not_zero()
			 * aggregation elsewhere.  Only reset if size > d_size
			 * here.  Once we really commit the change, this will
			 * also be assigned if it was a shrinkage.
			 */
			if (peer_device) {
				if (peer_device->d_size && size > peer_device->d_size)
					peer_device->d_size = size;
				if (size > peer_device->max_size)
					peer_device->max_size = size;
			}
			continue;
		}
		if (peer_device) {
			enum drbd_disk_state pdsk = peer_device->disk_state[NOW];

			dynamic_drbd_dbg(peer_device, "node_id: %u idx: %u bm-uuid: 0x%llx flags: 0x%lx max_size: %llu (%s)\n",
					node_id,
					peer_md->bitmap_index,
					peer_md->bitmap_uuid,
					peer_md->flags,
					peer_device->max_size,
					drbd_disk_str(pdsk));

			if (test_bit(HAVE_SIZES, peer_device->flags)) {
				/* If we still can see it, consider its last
				 * known size, even if it may have meanwhile
				 * detached from its disk.
				 * If we no longer see it, we may want to
				 * ignore the size we last knew, and
				 * "assume_peer_has_space".  */
				*max = min_not_zero(*max, peer_device->max_size);
				continue;
			}
		} else {
			dynamic_drbd_dbg(device, "node_id: %u idx: %u bm-uuid: 0x%llx flags: 0x%lx (not currently reachable)\n",
					node_id,
					peer_md->bitmap_index,
					peer_md->bitmap_uuid,
					peer_md->flags);
		}
		/* Even the currently diskless peer does not really know if it
		 * is diskless on purpose (a "DRBD client") or if it just was
		 * not possible to attach (backend device gone for some
		 * reason).  But we remember in our meta data if we have ever
		 * seen a peer disk for this peer.  If we did not ever see a
		 * peer disk, and it is not configured with a bitmap either,
		 * assume that's intentional.
		 */
		if (!test_bit(__MDF_PEER_DEVICE_SEEN, &peer_md->flags) &&
		    !(peer_device && want_bitmap(peer_device)))
			continue;

		all_known = false;
		/* don't break yet, min aggregation may still find a peer */
	}
	rcu_read_unlock();
	return all_known;
}

#define DDUMP_LLU(d, x) do { dynamic_drbd_dbg(d, "%u: " #x ": %llu\n", __LINE__, (unsigned long long)x); } while (0)

/* MUST hold a reference on ldev. */
sector_t
drbd_new_dev_size(struct drbd_device *device,
		sector_t agreed_max_size, /* with DDSF_2PC: what the reachable nodes agreed to */
		sector_t user_capped_size, /* want (at most) this much */
		enum dds_flags flags)
{
	struct drbd_resource *resource = device->resource;
	uint64_t p_size = 0;
	uint64_t la_size = device->ldev->md.effective_size; /* last agreed size */
	uint64_t m_size; /* my size */
	uint64_t size = 0;
	bool all_known_connected;

	/* If there are reachable_nodes, get_max_agreeable_size() will
	 * also aggregate the twopc.resize.new_size into their d_size
	 * and max_size.  Do that first, so drbd_partition_data_capacity()
	 * can use that new knowledge.
	 */

	all_known_connected = get_max_agreeable_size(device, &p_size,
		flags & DDSF_2PC ? resource->twopc_reply.reachable_nodes : 0);
	/* A node the transaction reached through a relay may have no peer
	 * device here, or a diskless one, so its answer can be missing from
	 * every cache above.  Take the aggregate as a term of its own, or the
	 * result could exceed what that node can do.
	 */
	if (flags & DDSF_2PC)
		p_size = min_not_zero(p_size, (uint64_t)agreed_max_size);
	m_size = drbd_partition_data_capacity(device);

	if (all_known_connected) {
		/* If we currently can see all peer devices,
		 * and p_size is still 0, apparently all our peers have been
		 * diskless, always.  If we have the only persistent backend,
		 * only our size counts. */
		DDUMP_LLU(device, p_size);
		DDUMP_LLU(device, m_size);
		p_size = min_not_zero(p_size, m_size);
	} else if (flags & DDSF_ASSUME_UNCONNECTED_PEER_HAS_SPACE) {
		DDUMP_LLU(device, p_size);
		DDUMP_LLU(device, m_size);
		DDUMP_LLU(device, la_size);
		p_size = min_not_zero(p_size, m_size);
		if (p_size > la_size)
			drbd_warn(device, "Resize forced while not fully connected!\n");
	} else {
		DDUMP_LLU(device, p_size);
		DDUMP_LLU(device, m_size);
		DDUMP_LLU(device, la_size);
		/* We currently cannot see all peer devices,
		 * fall back to what we last agreed upon. */
		p_size = min_not_zero(p_size, la_size);
	}

	DDUMP_LLU(device, p_size);
	DDUMP_LLU(device, m_size);
	size = min_not_zero(p_size, m_size);
	DDUMP_LLU(device, size);
	if (size == 0)
		drbd_err(device, "All nodes diskless!\n");

	if (user_capped_size > size)
		drbd_err(device, "Requested disk size is too big (%llu > %llu)kiB\n",
		    (unsigned long long)user_capped_size>>1,
		    (unsigned long long)size>>1);
	else if (user_capped_size)
		size = user_capped_size;

	return size;
}

/*
 * drbd_check_al_size() - Ensures that the AL is of the right size
 * @device:	DRBD device.
 *
 * Returns -EBUSY if current al lru is still used, -ENOMEM when allocation
 * failed, and 0 on success. You should call drbd_md_sync() after you called
 * this function.
 */
static int drbd_check_al_size(struct drbd_device *device, struct drbd_disk_conf *dc)
{
	struct lru_cache *n, *t;
	struct lc_element *e;
	unsigned int in_use;
	int i;

	if (device->act_log &&
	    device->act_log->nr_elements == dc->al_extents)
		return 0;

	in_use = 0;
	t = device->act_log;
	n = lc_create("act_log", drbd_al_ext_cache, AL_UPDATES_PER_TRANSACTION,
		dc->al_extents, sizeof(struct al_extent), offsetof(struct al_extent, lce));

	if (n == NULL) {
		drbd_err(device, "Cannot allocate act_log lru!\n");
		return -ENOMEM;
	}
	spin_lock_irq(&device->al_lock);
	if (t) {
		for (i = 0; i < t->nr_elements; i++) {
			e = lc_element_by_index(t, i);
			if (e->refcnt)
				drbd_err(device, "refcnt(%d)==%d\n",
				    e->lc_number, e->refcnt);
			in_use += e->refcnt;
		}
	}
	if (!in_use)
		device->act_log = n;
	spin_unlock_irq(&device->al_lock);
	if (in_use) {
		drbd_err(device, "Activity log still in use!\n");
		lc_destroy(n);
		return -EBUSY;
	} else {
		lc_destroy(t);
		device->al_writ_cnt = 0;
		memset(device->al_histogram, 0, sizeof(device->al_histogram));
	}
	drbd_md_mark_dirty(device); /* we changed device->act_log->nr_elemens */
	return 0;
}

static u32 common_connection_features(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	u32 features = -1;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (connection->cstate[NOW] < C_CONNECTED)
			continue;
		features &= connection->agreed_features;
	}
	rcu_read_unlock();

	return features;
}

static unsigned int drbd_max_discard_sectors(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	unsigned int s = DRBD_MAX_BBIO_SECTORS;

	/* when we introduced WRITE_SAME support, we also bumped
	 * our maximum supported batch bio size used for discards. */
	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (connection->cstate[NOW] == C_CONNECTED &&
		    !(connection->agreed_features & DRBD_FF_WSAME)) {
			/* before, with DRBD <= 8.4.6, we only allowed up to one AL_EXTENT_SIZE. */
			s = AL_EXTENT_SIZE >> SECTOR_SHIFT;
			break;
		}
	}
	rcu_read_unlock();

	return s;
}

static bool drbd_discard_supported(struct drbd_device *device,
		struct drbd_backing_dev *bdev)
{
	if (bdev && !bdev_max_discard_sectors(bdev->backing_bdev))
		return false;

	if (!(common_connection_features(device->resource) & DRBD_FF_TRIM)) {
		drbd_info(device,
			"peer DRBD too old, does not support TRIM: disabling discards\n");
		return false;
	}

	return true;
}

static void get_common_queue_limits(struct queue_limits *common_limits,
		struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	struct queue_limits peer_limits = { 0 };

	blk_set_stacking_limits(common_limits);
	common_limits->max_hw_sectors = device->device_conf.max_bio_size >> SECTOR_SHIFT;
	common_limits->max_sectors = device->device_conf.max_bio_size >> SECTOR_SHIFT;
	common_limits->physical_block_size = device->device_conf.block_size;
	common_limits->logical_block_size = device->device_conf.block_size;
	common_limits->io_min = device->device_conf.block_size;
	common_limits->max_hw_zone_append_sectors = 0;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (!test_bit(HAVE_SIZES, peer_device->flags) &&
		    peer_device->repl_state[NOW] < L_ESTABLISHED)
			continue;
		blk_set_stacking_limits(&peer_limits);
		peer_limits.logical_block_size = peer_device->q_limits.logical_block_size;
		peer_limits.physical_block_size = peer_device->q_limits.physical_block_size;
		peer_limits.alignment_offset = peer_device->q_limits.alignment_offset;
		peer_limits.io_min = peer_device->q_limits.io_min;
		peer_limits.io_opt = peer_device->q_limits.io_opt;
		peer_limits.max_hw_sectors = peer_device->q_limits.max_bio_size >> SECTOR_SHIFT;
		peer_limits.max_sectors = peer_device->q_limits.max_bio_size >> SECTOR_SHIFT;
		blk_stack_limits(common_limits, &peer_limits, 0);
	}
	rcu_read_unlock();
}

void drbd_reconsider_queue_parameters(struct drbd_device *device, struct drbd_backing_dev *bdev)
{
	struct request_queue * const q = device->rq_queue;
	struct queue_limits lim;
	struct request_queue *b = NULL;

	lim = queue_limits_start_update(q);
	get_common_queue_limits(&lim, device);

	/*
	 * discard_granularity == DRBD_DISCARD_GRANULARITY_DEF (sentinel):
	 *   not explicitly configured; use the legacy heuristic
	 *   (drbd_discard_supported decides, granularity=512).
	 * discard_granularity == 0: explicitly disable discards.
	 * discard_granularity > 0: use the configured value and enable discards
	 *   unconditionally (e.g. LINSTOR knows the real granularity from
	 *   storage pool info and configures it for diskless primaries or to
	 *   advertise a larger granularity than strictly required).
	 */
	if (device->device_conf.discard_granularity == DRBD_DISCARD_GRANULARITY_DEF) {
		if (drbd_discard_supported(device, bdev)) {
			lim.discard_granularity = 512;
			lim.max_hw_discard_sectors = drbd_max_discard_sectors(device->resource);
		} else {
			lim.discard_granularity = 0;
			lim.max_hw_discard_sectors = 0;
		}
	} else if (device->device_conf.discard_granularity) {
		lim.discard_granularity = device->device_conf.discard_granularity;
		lim.max_hw_discard_sectors = drbd_max_discard_sectors(device->resource);
	} else {
		lim.discard_granularity = 0;
		lim.max_hw_discard_sectors = 0;
	}

	if (bdev) {
		b = bdev->backing_bdev->bd_disk->queue;
		blk_stack_limits(&lim, &b->limits, 0);
		/*
		 * blk_set_stacking_limits() cleared the features, and
		 * blk_stack_limits() may or may not have inherited
		 * BLK_FEAT_STABLE_WRITES from the backing device.
		 *
		 * DRBD always requires stable writes because:
		 * 1. The same bio data is read for both local disk I/O and
		 *    network transmission. If the page changes mid-flight,
		 *    the local and remote copies could diverge.
		 * 2. When data integrity is enabled, DRBD calculates a
		 *    checksum before sending the data. If the page changes
		 *    between checksum calculation and transmission, the
		 *    receiver will detect a checksum mismatch.
		 */
		lim.features |= BLK_FEAT_STABLE_WRITES;

		/*
		 * blk_stack_limits() uses max() for discard_granularity and
		 * min_not_zero() for max_hw_discard_sectors, both of which can
		 * re-enable discards from the backing device even when the user
		 * explicitly disabled them (discard_granularity == 0).
		 */
		if (device->device_conf.discard_granularity == 0) {
			lim.discard_granularity = 0;
			lim.max_hw_discard_sectors = 0;
		}
	} else {
		lim.features = BLK_FEAT_WRITE_CACHE | BLK_FEAT_FUA |
			       BLK_FEAT_ROTATIONAL | BLK_FEAT_STABLE_WRITES;
	}

	/*
	 * If we can handle "zeroes" efficiently on the protocol,
	 * we want to do that, even if our backend does not announce
	 * max_write_zeroes_sectors itself.
	 */
	if (common_connection_features(device->resource) & DRBD_FF_WZEROES)
		lim.max_write_zeroes_sectors = DRBD_MAX_BBIO_SECTORS;
	else
		lim.max_write_zeroes_sectors = 0;
	lim.max_hw_wzeroes_unmap_sectors = 0;

	if ((lim.discard_granularity >> SECTOR_SHIFT) >
	    lim.max_hw_discard_sectors) {
		/*
		 * discard_granularity is the smallest supported unit of a
		 * discard. If that is larger than the maximum supported discard
		 * size, we need to disable discards altogether.
		 */
		lim.discard_granularity = 0;
		lim.max_hw_discard_sectors = 0;
	}

	if (queue_limits_commit_update(q, &lim))
		drbd_err(device, "setting new queue limits failed\n");
}

/* Make sure IO is suspended before calling this function(). */
static void drbd_try_suspend_al(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool suspend = true;
	int max_peers = device->ldev->md.max_peers, bitmap_index;

	if (device->bitmap) {
		for (bitmap_index = 0; bitmap_index < max_peers; bitmap_index++) {
			if (_drbd_bm_total_weight(device, bitmap_index) != drbd_bm_bits(device))
				return;
		}
	}

	if (!drbd_al_try_lock(device)) {
		drbd_warn(device, "Failed to lock al in %s()", __func__);
		return;
	}

	drbd_al_shrink(device);
	read_lock_irq(&device->resource->state_rwlock);
	for_each_peer_device(peer_device, device) {
		if (peer_device->repl_state[NOW] >= L_ESTABLISHED) {
			suspend = false;
			break;
		}
	}
	if (suspend)
		suspend = !test_and_set_bit(AL_SUSPENDED, &device->flags);
	read_unlock_irq(&device->resource->state_rwlock);
	lc_unlock(device->act_log);
	wake_up(&device->al_wait);

	if (suspend)
		drbd_info(device, "Suspended AL updates\n");
}


static unsigned int drbd_al_extents_max(struct drbd_backing_dev *bdev)
{
	/* This is limited by 16 bit "slot" numbers,
	 * and by available on-disk context storage.
	 *
	 * Also (u16)~0 is special (denotes a "free" extent).
	 *
	 * One transaction occupies one 4kB on-disk block,
	 * we have n such blocks in the on disk ring buffer,
	 * the "current" transaction may fail (n-1),
	 * and there is 919 slot numbers context information per transaction.
	 *
	 * 72 transaction blocks amounts to more than 2**16 context slots,
	 * so cap there first.
	 */
	const unsigned int max_al_nr = DRBD_AL_EXTENTS_MAX;
	const unsigned int sufficient_on_disk =
		(max_al_nr + AL_CONTEXT_PER_TRANSACTION - 1)
		/AL_CONTEXT_PER_TRANSACTION;

	unsigned int al_size_4k = bdev->md.al_size_4k;

	if (al_size_4k > sufficient_on_disk)
		return max_al_nr;

	return (al_size_4k - 1) * AL_CONTEXT_PER_TRANSACTION;
}

static bool write_ordering_changed(struct drbd_disk_conf *a, struct drbd_disk_conf *b)
{
	return	a->disk_barrier != b->disk_barrier ||
		a->disk_flushes != b->disk_flushes ||
		a->disk_drain != b->disk_drain;
}

static void sanitize_disk_conf(struct drbd_device *device, struct drbd_disk_conf *disk_conf,
			       struct drbd_backing_dev *nbc)
{
	struct block_device *bdev = nbc->backing_bdev;

	if (disk_conf->al_extents < DRBD_AL_EXTENTS_MIN)
		disk_conf->al_extents = DRBD_AL_EXTENTS_MIN;
	if (disk_conf->al_extents > drbd_al_extents_max(nbc))
		disk_conf->al_extents = drbd_al_extents_max(nbc);

	if (!bdev_max_discard_sectors(bdev)) {
		if (disk_conf->rs_discard_granularity) {
			disk_conf->rs_discard_granularity = 0; /* disable feature */
			drbd_info(device, "rs_discard_granularity feature disabled\n");
		}
	}

	/* To be effective, rs_discard_granularity must not be larger than the
	 * maximum resync request size, and multiple of 4k
	 * (preferably a power-of-two multiple 4k).
	 * See also make_resync_request().
	 * That also means that if q->limits.discard_granularity or
	 * q->limits.discard_alignment are "odd", rs_discard_granularity won't
	 * be particularly effective, or not effective at all.
	 */
	if (disk_conf->rs_discard_granularity) {
		unsigned int new_discard_granularity =
			disk_conf->rs_discard_granularity;
		unsigned int discard_sectors = bdev_max_discard_sectors(bdev);
		unsigned int discard_granularity = bdev_discard_granularity(bdev);

		/* should be at least the discard_granularity of the bdev,
		 * and preferably a multiple (or the backend won't be able to
		 * discard some of the "cuttings").
		 * This also sanitizes nonsensical settings like "77 byte".
		 */
		new_discard_granularity = roundup(new_discard_granularity,
				discard_granularity);

		/* more than the max resync request size won't work anyways */
		discard_sectors = min(discard_sectors,
				DRBD_RS_DISCARD_GRANULARITY_MAX >> SECTOR_SHIFT);
		/* Avoid compiler warning about truncated integer.
		 * The min() above made sure the result fits even after left shift. */
		new_discard_granularity = min(
				new_discard_granularity >> SECTOR_SHIFT,
				discard_sectors) << SECTOR_SHIFT;
		/* less than the backend discard granularity is allowed if
		   the backend granularity is a multiple of the configured value */
		if (new_discard_granularity < discard_granularity &&
		    discard_granularity % new_discard_granularity != 0)
			new_discard_granularity = 0;

		if (disk_conf->rs_discard_granularity != new_discard_granularity) {
			drbd_info(device, "rs_discard_granularity changed to %d\n",
					new_discard_granularity);
			disk_conf->rs_discard_granularity = new_discard_granularity;
		}
	}
}

static int disk_opts_check_al_size(struct drbd_device *device, struct drbd_disk_conf *dc)
{
	int err = -EBUSY;

	if (device->act_log &&
	    device->act_log->nr_elements == dc->al_extents)
		return 0;

	drbd_suspend_io(device, READ_AND_WRITE);
	/* If IO completion is currently blocked, we would likely wait
	 * "forever" for the activity log to become unused. So we don't. */
	if (atomic_read(&device->ap_bio_cnt[WRITE]) || atomic_read(&device->ap_bio_cnt[READ]))
		goto out;

	wait_event(device->al_wait, drbd_al_try_lock(device));
	drbd_al_shrink(device);
	err = drbd_al_flush_after_shrink(device);
	if (!err)
		err = drbd_check_al_size(device, dc);
	lc_unlock(device->act_log);
	wake_up(&device->al_wait);
out:
	drbd_resume_io(device);
	return err;
}

static struct drbd_connection *the_only_peer_with_disk(struct drbd_device *device,
						       enum which_state which)
{
	const int my_node_id = device->resource->res_opts.node_id;
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	struct drbd_connection *connection = NULL;
	struct drbd_peer_device *peer_device;
	int node_id, peer_disks = 0;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		if (node_id == my_node_id)
			continue;

		if (test_bit(__MDF_PEER_DEVICE_SEEN, &peer_md[node_id].flags))
			peer_disks++;

		if (peer_disks > 1)
			return NULL;

		rcu_read_lock();
		peer_device = peer_device_by_node_id(device, node_id);
		if (peer_device) {
			enum drbd_disk_state pdsk = peer_device->disk_state[which];

			if (pdsk >= D_INCONSISTENT && pdsk != D_UNKNOWN)
				connection = peer_device->connection;
		}
		rcu_read_unlock();
	}
	return connection;
}

static void __update_mdf_al_disabled(struct drbd_device *device, bool al_updates,
				     enum which_state which)
{
	struct drbd_md *md = &device->ldev->md;
	struct drbd_connection *peer = NULL;
	bool al_updates_old = !(md->flags & MDF_AL_DISABLED) ||
			      test_bit(AL_ENABLE_PENDING, &device->flags);
	bool optimized = false;

	if (al_updates)
		peer = the_only_peer_with_disk(device, which);

	/* With CRASHED_PRIMARY set, the next attach after a crash reads a
	 * disabled AL as "crashed as Primary without AL" and sets all bits.
	 */
	if (device->bitmap == NULL ||
	    (al_updates && device->ldev->md.max_peers == 1 &&
	    peer && peer->peer_role[which] == R_PRIMARY &&
	    device->resource->role[which] == R_SECONDARY &&
	    !test_bit(PROMOTING, &device->flags) &&
	    !test_bit(CRASHED_PRIMARY, &device->flags))) {
		al_updates = false;
		optimized = true;
	}

	if (al_updates_old == al_updates)
		return;

	if (al_updates) {
		drbd_info(device, "Enabling local AL-updates\n");
		/* Extents that became active meanwhile have no transaction;
		 * drbd_al_begin_io_commit() writes them, then clears the flag.
		 */
		if (!drbd_md_dax_active(device->ldev)) {
			set_bit(AL_ENABLE_PENDING, &device->flags);
			return;
		}
		md->flags &= ~MDF_AL_DISABLED;
	} else {
		drbd_info(device, "Disabling local AL-updates %s\n",
			  optimized ? "(optimization)" : "(config)");
		clear_bit(AL_ENABLE_PENDING, &device->flags);
		md->flags |= MDF_AL_DISABLED;
	}
	drbd_md_mark_dirty(device);
}

/**
 * drbd_update_mdf_al_disabled() - update the MDF_AL_DISABLED bit in md.flags
 * @device: DRBD device
 * @which: OLD or NEW
 *
 * This function also optimizes performance by turning off al-updates when:
 * - the cluster has only two nodes with backing disk
 * - the other node with a backing disk is the primary
 * - this node is not a crashed primary
 */
void drbd_update_mdf_al_disabled(struct drbd_device *device, enum which_state which)
{
	bool al_updates;

	if (!get_ldev(device))
		return;

	rcu_read_lock();
	al_updates = rcu_dereference(device->ldev->disk_conf)->al_updates;
	rcu_read_unlock();
	__update_mdf_al_disabled(device, al_updates, which);

	put_ldev(device);
}

static void update_mdf_al_disabled_now(struct drbd_device *device)
{
	bool al_updates;

	rcu_read_lock();
	al_updates = rcu_dereference(device->ldev->disk_conf)->al_updates;
	rcu_read_unlock();

	wait_event(device->al_wait, drbd_al_try_lock_for_transaction(device));
	read_lock_irq(&device->resource->state_rwlock);
	__update_mdf_al_disabled(device, al_updates, NOW);
	read_unlock_irq(&device->resource->state_rwlock);
	lc_unlock(device->act_log);
	wake_up(&device->al_wait);
}

/* Turn AL updates on, and write the in-core AL, before the promotion sets
 * MDF_CRASHED_PRIMARY. A promotion would turn them on anyway.
 */
static void al_promote_begin(struct drbd_resource *resource)
{
	struct drbd_device *device;
	int vnr;

	idr_for_each_entry(&resource->devices, device, vnr) {
		set_bit(PROMOTING, &device->flags);
		if (get_ldev(device)) {
			update_mdf_al_disabled_now(device);
			drbd_al_enable_now(device);
			put_ldev(device);
		}
	}
}

static void al_promote_end(struct drbd_resource *resource)
{
	struct drbd_device *device;
	int vnr;

	idr_for_each_entry(&resource->devices, device, vnr) {
		clear_bit(PROMOTING, &device->flags);
		if (get_ldev(device)) {
			update_mdf_al_disabled_now(device);
			put_ldev(device);
		}
	}
}

static void send_sync_param_record_verify_alg(struct drbd_peer_device *peer_device)
{
	struct drbd_resource *resource = peer_device->device->resource;

	if (drbd_send_sync_param(peer_device))
		return;
	mutex_lock(&resource->conf_update);
	drbd_record_peer_verify_alg(peer_device);
	mutex_unlock(&resource->conf_update);
}

int drbd_adm_disk_opts(struct drbd_adm_ctx *adm_ctx)
{
	enum drbd_ret_code retcode = NO_ERROR;
	struct drbd_device *device;
	struct drbd_resource *resource;
	struct drbd_disk_conf *new_disk_conf, *old_disk_conf;
	struct drbd_peer_device *peer_device;
	int err;

	device = adm_ctx->device;
	resource = device->resource;
	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}

	/* we also need a disk
	 * to change the options on */
	if (!get_ldev(device)) {
		retcode = ERR_NO_DISK;
		goto out;
	}

	new_disk_conf = kmalloc_obj(struct drbd_disk_conf);
	if (!new_disk_conf) {
		retcode = ERR_NOMEM;
		goto fail;
	}

	mutex_lock(&resource->conf_update);
	old_disk_conf = rcu_dereference_protected(device->ldev->disk_conf,
						  lockdep_is_held(&resource->conf_update));
	*new_disk_conf = *old_disk_conf;
	if (adm_ctx->set_defaults)
		drbd_set_disk_conf_defaults(new_disk_conf);

	err = drbd_adm_overlay_disk_conf(adm_ctx, new_disk_conf);
	if (err && err != -ENOMSG) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto fail_unlock;
	}

	if (adm_ctx->d->attr_present(adm_ctx, DRBD_ADM_F_DISK_BACKING_DEV) ||
	    adm_ctx->d->attr_present(adm_ctx, DRBD_ADM_F_DISK_META_DEV) ||
	    adm_ctx->d->attr_present(adm_ctx, DRBD_ADM_F_DISK_META_DEV_IDX) ||
	    adm_ctx->d->attr_present(adm_ctx, DRBD_ADM_F_DISK_SIZE)) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg(adm_ctx, "%s", "cannot change invariant setting");
		goto fail_unlock;
	}

	sanitize_disk_conf(device, new_disk_conf, device->ldev);

	err = disk_opts_check_al_size(device, new_disk_conf);
	if (err) {
		/* Could be just "busy". Ignore?
		 * Introduce dedicated error code? */
		drbd_adm_msg(adm_ctx, "%s",
			"Try again without changing current al-extents setting");
		retcode = ERR_NOMEM;
		goto fail_unlock;
	}

	if (!old_disk_conf->d_bitmap && new_disk_conf->d_bitmap) {
		struct drbd_md *md = &device->ldev->md;
		struct drbd_bitmap *bitmap;

		bitmap = drbd_bm_alloc(md->max_peers, md->bm_block_shift);
		if (!bitmap) {
			drbd_adm_msg(adm_ctx, "%s", "Failed to allocate bitmap");
			retcode = ERR_NOMEM;
			goto fail_unlock;
		}
		_drbd_bm_lock(device, bitmap, NULL, __func__, BM_LOCK_ALL);
		err = drbd_bm_resize(device, bitmap, get_capacity(device->vdisk), true);
		_drbd_bm_unlock(device, bitmap);
		if (err) {
			kfree(bitmap);
			drbd_adm_msg(adm_ctx, "%s", "Failed to allocate bitmap pages");
			retcode = ERR_NOMEM;
			goto fail_unlock;
		}

		/* Publish only after bm_pages is populated, otherwise readers
		 * in __bm_op() can observe device->bitmap != NULL with
		 * bm_pages == NULL and trip the assertion.  No
		 * smp_load_acquire() needed: bm_pages is always read under
		 * bitmap->bm_lock, and lockless NULL-checks are ordered by
		 * address dependency.
		 */
		smp_store_release(&device->bitmap, bitmap);

		drbd_bitmap_io(device, &drbd_bm_write, "write from disk_opts", BM_LOCK_ALL, NULL);
	} else if (old_disk_conf->d_bitmap && !new_disk_conf->d_bitmap) {
		/* That would be quite some effort, and there is no use case for this */
		drbd_adm_msg(adm_ctx, "%s", "Online freeing of the bitmap not supported");
		retcode = ERR_INVALID_REQUEST;
		goto fail_unlock;
	}

	lock_all_resources();
	retcode = drbd_resync_after_valid(device, new_disk_conf->resync_after);
	if (retcode == NO_ERROR) {
		rcu_assign_pointer(device->ldev->disk_conf, new_disk_conf);
		drbd_resync_after_changed(device);
	}
	unlock_all_resources();

	if (retcode != NO_ERROR)
		goto fail_unlock;

	mutex_unlock(&resource->conf_update);

	assign_bit(MD_NO_FUA, &device->flags, !new_disk_conf->md_flushes);

	if (write_ordering_changed(old_disk_conf, new_disk_conf))
		drbd_bump_write_ordering(device->resource, NULL, WO_BIO_BARRIER);

	if (old_disk_conf->discard_zeroes_if_aligned !=
	    new_disk_conf->discard_zeroes_if_aligned)
		drbd_reconsider_queue_parameters(device, device->ldev);

	/* No extent becomes active without a transaction before the superblock
	 * says AL updates are off.
	 */
	wait_event(device->al_wait, drbd_al_try_lock_for_transaction(device));
	__update_mdf_al_disabled(device, new_disk_conf->al_updates, NOW);
	drbd_md_sync_if_dirty(device);
	lc_unlock(device->act_log);
	wake_up(&device->al_wait);
	drbd_al_enable_now(device);

	for_each_peer_device(peer_device, device) {
		if (peer_device->repl_state[NOW] >= L_ESTABLISHED)
			send_sync_param_record_verify_alg(peer_device);
	}

	kvfree_rcu_mightsleep(old_disk_conf);
	mod_timer(&device->request_timer, jiffies + HZ);
	goto success;

fail_unlock:
	mutex_unlock(&resource->conf_update);
 fail:
	kfree(new_disk_conf);
success:
	if (retcode != NO_ERROR)
		synchronize_rcu();
	put_ldev(device);
 out:
	mutex_unlock(&adm_ctx->resource->adm_mutex);
out_no_adm_mutex:
	adm_ctx->result = retcode;
	return 0;
}

static void mutex_unlock_cond(struct mutex *mutex, bool *have_mutex)
{
	if (*have_mutex) {
		mutex_unlock(mutex);
		*have_mutex = false;
	}
}

static void update_resource_dagtag(struct drbd_resource *resource, struct drbd_backing_dev *bdev)
{
	u64 dagtag = 0;
	int node_id;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_md *peer_md;

		if (bdev->md.node_id == node_id)
			continue;

		peer_md = &bdev->md.peers[node_id];

		if (peer_md->bitmap_uuid)
			dagtag = max(peer_md->bitmap_dagtag, dagtag);
	}

	spin_lock_irq(&resource->tl_update_lock);
	if (dagtag > resource->dagtag_sector) {
		if (resource->dagtag_sector != resource->dagtag_from_backing_dev)
			resource->dagtag_before_attach = resource->dagtag_sector;
		resource->dagtag_from_backing_dev = dagtag;
		WRITE_ONCE(resource->dagtag_sector, dagtag);
	}
	spin_unlock_irq(&resource->tl_update_lock);
}

static int used_bitmap_slots(struct drbd_backing_dev *bdev)
{
	int node_id;
	int used = 0;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_md *peer_md = &bdev->md.peers[node_id];

		if (test_bit(__MDF_HAVE_BITMAP, &peer_md->flags))
			used++;
	}
	if (drbd_cbt_bitmap_index(bdev) != -1)
		used++;

	return used;
}

static bool bitmap_index_vacant(struct drbd_backing_dev *bdev, int bitmap_index)
{
	int node_id;

	if (drbd_cbt_bitmap_index(bdev) == bitmap_index)
		return false;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_md *peer_md = &bdev->md.peers[node_id];

		if (peer_md->bitmap_index == bitmap_index)
			return false;
	}
	return true;
}

int drbd_unallocated_index(struct drbd_backing_dev *bdev)
{
	int bitmap_index;
	int bm_max_peers = bdev->md.max_peers;

	for (bitmap_index = 0; bitmap_index < bm_max_peers; bitmap_index++) {
		if (bitmap_index_vacant(bdev, bitmap_index))
			return bitmap_index;
	}

	return -1;
}

static int
allocate_bitmap_index(struct drbd_peer_device *peer_device,
		      struct drbd_backing_dev *nbc)
{
	const int peer_node_id = peer_device->connection->peer_node_id;
	struct drbd_peer_md *peer_md = &nbc->md.peers[peer_node_id];
	int bitmap_index;

	bitmap_index = drbd_unallocated_index(nbc);
	if (bitmap_index == -1) {
		drbd_err(peer_device, "Not enough free bitmap slots\n");
		return -ENOSPC;
	}

	peer_md->bitmap_index = bitmap_index;
	peer_device->bitmap_index = bitmap_index;
	set_bit(__MDF_HAVE_BITMAP, &peer_md->flags);
	/* The slot comes with the day-0 tracking bits of an unallocated slot,
	 * or with whatever is on disk; neither says who set them. A record
	 * this node id kept from an earlier peer does not describe them.
	 */
	peer_md->placeholder_src = 0;
	peer_md->placeholder_src_complete = false;

	return 0;
}

static struct drbd_peer_md *day0_peer_md(struct drbd_device *device, int exclude)
{
	int node_id = drbd_day0_node_id(&device->ldev->md, exclude);

	return node_id == -1 ? NULL : &device->ldev->md.peers[node_id];
}

/* Clear the flags in "mask", one bit at a time, so that a concurrent set_bit()
 * on a flag outside the mask is not lost.
 */
static void clear_peer_md_flags(struct drbd_peer_md *peer_md, u32 mask)
{
	unsigned long bits = mask;
	int bit;

	for_each_set_bit(bit, &bits, 32)
		clear_bit(bit, &peer_md->flags);
}

/*
 * Clear the slot for this peer in the metadata. If md_flags is empty, clear
 * the slot completely. Otherwise make it a slot for a diskless peer. Also
 * clear any bitmap associated with this peer.
 */
static int clear_peer_slot(struct drbd_device *device, int peer_node_id, u32 md_flags)
{
	struct drbd_peer_md *peer_md, *day0_md;
	struct meta_data_on_disk_9 *buffer;
	int from_index, freed_index;
	bool free_bitmap_slot;

	if (!get_ldev(device))
		return -ENODEV;

	peer_md = &device->ldev->md.peers[peer_node_id];
	/* Not MDF_HAVE_BITMAP: a peer with "bitmap no" keeps its slot on disk. */
	free_bitmap_slot = peer_md->bitmap_index != -1;
	if (free_bitmap_slot) {
		drbd_suspend_io(device, WRITE_ONLY);

		/*
		 * Unallocated slots are considered to track writes to the
		 * device since day 0. In order to keep that promise, copy the
		 * bitmap from an unallocated slot to this one, or set it to
		 * all out-of-sync.
		 */

		from_index = drbd_unallocated_index(device->ldev);
		freed_index = peer_md->bitmap_index;

		/* Take the bitmap lock before md_buffer. Correct order. */
		drbd_bm_lock(device, __func__, BM_LOCK_BULK);
	}
	buffer = drbd_md_get_buffer(device, __func__); /* lock meta-data IO to superblock */
	if (buffer == NULL)
		goto out_no_buffer;

	/* Look for day0 UUID before changing this peer slot to a day0 slot. */
	day0_md = day0_peer_md(device, peer_node_id);

	clear_peer_md_flags(peer_md, ~md_flags | MDF_HAVE_BITMAP);
	peer_md->bitmap_index = -1;

	if (free_bitmap_slot) {
		/*
		 * Regular bitmap OPs (calling into bm_op()) can run in parallel to
		 * drbd_bm_copy_slot() and interleave with it as drbd_bm_copy_slot()
		 * gives up its locks when it moves on to the next source page.
		 * The bitmap->bm_all_slots_lock ensures that drbd_set_sync()
		 * (which iterates over multiple slots) does not interleave with
		 * drbd_bm_copy_slot() while it copies data from one slot to another
		 * one.
		 */
		if (from_index != -1)
			drbd_bm_copy_slot(device, from_index, freed_index);
		else
			_drbd_bm_set_many_bits(device, freed_index, 0, -1UL);

		drbd_bm_write(device, NULL);
	}

	/*
	 * When we forget a peer, we clear the flags. In this case, reset the
	 * bitmap UUID to the day0 UUID. Peer slots without any bitmap index or
	 * any flags set should always contain the day0 UUID.
	 */
	if (!peer_md->flags && day0_md) {
		/* Assign directly, not via drbd_set_peer_bitmap_uuid(): a day0 slot must
		 * keep flags == 0, and is implicitly a divergence bitmap through the
		 * !MDF_HAVE_BITMAP path, so it must not gain MDF_PEER_DIVERGENCE_BITMAP.
		 */
		peer_md->bitmap_uuid = day0_md->bitmap_uuid;
		peer_md->bitmap_dagtag = day0_md->bitmap_dagtag;
	} else {
		drbd_set_peer_bitmap_uuid(peer_md, 0, 0);
	}

	clear_bit(MD_DIRTY, &device->flags);
	drbd_md_write(device, buffer);
	drbd_md_put_buffer(device);

 out_no_buffer:
	if (free_bitmap_slot) {
		drbd_bm_unlock(device);
		drbd_resume_io(device);
	}

	put_ldev(device);

	return 0;
}

bool want_bitmap(struct drbd_peer_device *peer_device)
{
	struct drbd_peer_device_conf *pdc;
	bool want_bitmap = false;

	rcu_read_lock();
	pdc = rcu_dereference(peer_device->conf);
	if (pdc)
		want_bitmap |= pdc->bitmap;
	rcu_read_unlock();

	return want_bitmap;
}

static void close_backing_dev(struct drbd_device *device,
		struct file *bdev_file, bool do_bd_unlink)
{
	if (!bdev_file)
		return;
	if (do_bd_unlink)
		bd_unlink_disk_holder(file_bdev(bdev_file), device->vdisk);
	fput(bdev_file);
}

void drbd_backing_dev_free(struct drbd_device *device, struct drbd_backing_dev *ldev)
{
	if (ldev == NULL)
		return;

	drbd_dax_close(ldev);

	close_backing_dev(device,
			  ldev->f_md_bdev,
			  ldev->md_bdev != ldev->backing_bdev);
	close_backing_dev(device, ldev->backing_bdev_file, true);

	kfree(rcu_dereference_protected(ldev->disk_conf, 1));
	kfree(ldev);
}

static struct file *open_backing_dev(struct drbd_device *device,
		const char *bdev_path, void *claim_ptr)
{
	struct file *file = bdev_file_open_by_path(bdev_path,
				  BLK_OPEN_READ | BLK_OPEN_WRITE,
				  claim_ptr, NULL);
	if (IS_ERR(file)) {
		drbd_err(device, "open(\"%s\") failed with %ld\n",
				bdev_path, PTR_ERR(file));
	}
	return file;
}

static int link_backing_dev(struct drbd_device *device,
		const char *bdev_path, struct file *file)
{
	int err = bd_link_disk_holder(file_bdev(file), device->vdisk);

	if (err) {
		drbd_err(device, "bd_link_disk_holder(\"%s\", ...) failed with %d\n",
				bdev_path, err);
	}
	return err;
}

static int open_backing_devices(struct drbd_device *device,
		struct drbd_disk_conf *new_disk_conf,
		struct drbd_backing_dev *nbc)
{
	struct file *file;
	void *meta_claim_ptr;
	int err;

	file = open_backing_dev(device, new_disk_conf->backing_dev, device);
	if (IS_ERR(file))
		return ERR_OPEN_DISK;

	err = link_backing_dev(device, new_disk_conf->backing_dev, file);
	if (err) {
		/* close without unlinking; otherwise error path will try to unlink */
		close_backing_dev(device, file, false);
		return ERR_OPEN_DISK;
	}
	nbc->backing_bdev = file_bdev(file);
	nbc->backing_bdev_file = file;

	/* meta_claim_ptr: device, if claimed exclusively; shared drbd_m_holder,
	 * if potentially shared with other drbd minors
	 */
	meta_claim_ptr = (new_disk_conf->meta_dev_idx < 0) ?
		(void *)device : (void *)drbd_m_holder;
	/*
	 * meta_dev_idx >= 0: external fixed size, possibly multiple
	 * drbd sharing one meta device.  TODO in that case, paranoia
	 * check that [md_bdev, meta_dev_idx] is not yet used by some
	 * other drbd minor!  (if you use drbd.conf + drbdadm, that
	 * should check it for you already; but if you don't, or
	 * someone fooled it, we need to double check here)
	 */
	file = open_backing_dev(device, new_disk_conf->meta_dev, meta_claim_ptr);
	if (IS_ERR(file))
		return ERR_OPEN_MD_DISK;

	/* avoid double bd_claim_by_disk() for the same (source,target) tuple,
	 * as would happen with internal metadata. */
	if (file_bdev(file) != nbc->backing_bdev) {
		err = link_backing_dev(device, new_disk_conf->meta_dev, file);
		if (err) {
			/* close without unlinking; otherwise error path will try to unlink */
			close_backing_dev(device, file, false);
			return ERR_OPEN_MD_DISK;
		}
	}

	nbc->md_bdev = file_bdev(file);
	nbc->f_md_bdev = file;
	return NO_ERROR;
}

static int check_activity_log_stripe_size(struct drbd_device *device, struct drbd_md *md)
{
	u32 al_stripes = md->al_stripes;
	u32 al_stripe_size_4k = md->al_stripe_size_4k;
	u64 al_size_4k;

	/* both not set: default to old fixed size activity log */
	if (al_stripes == 0 && al_stripe_size_4k == 0) {
		al_stripes = 1;
		al_stripe_size_4k = (32768 >> 9)/8;
	}

	/* some paranoia plausibility checks */

	/* we need both values to be set */
	if (al_stripes == 0 || al_stripe_size_4k == 0)
		goto err;

	al_size_4k = (u64)al_stripes * al_stripe_size_4k;

	/* Upper limit of activity log area, to avoid potential overflow
	 * problems in al_tr_number_to_on_disk_sector(). As right now, more
	 * than 72 * 4k blocks total only increases the amount of history,
	 * limiting this arbitrarily to 16 GB is not a real limitation ;-)  */
	if (al_size_4k > (16 * 1024 * 1024/4))
		goto err;

	/* Lower limit: we need at least 8 transaction slots (32kB)
	 * to not break existing setups */
	if (al_size_4k < (32768 >> 9)/8)
		goto err;

	md->al_stripes = al_stripes;
	md->al_stripe_size_4k = al_stripe_size_4k;
	md->al_size_4k = al_size_4k;

	return 0;
err:
	drbd_err(device, "invalid activity log striping: al_stripes=%u, al_stripe_size_4k=%u\n",
			al_stripes, al_stripe_size_4k);
	return -EINVAL;
}

static int check_offsets_and_sizes(struct drbd_device *device, struct drbd_backing_dev *bdev)
{
	sector_t capacity = drbd_get_capacity(bdev->md_bdev);
	struct drbd_md *md = &bdev->md;
	s32 on_disk_al_sect;
	s32 on_disk_bm_sect;

	if (md->max_peers > DRBD_PEERS_MAX) {
		drbd_err(device, "bm_max_peers too high\n");
		goto err;
	}

	/* The on-disk size of the activity log, calculated from offsets, and
	 * the size of the activity log calculated from the stripe settings,
	 * should match.
	 * Though we could relax this a bit: it is ok, if the striped activity log
	 * fits in the available on-disk activity log size.
	 * Right now, that would break how resize is implemented.
	 * TODO: make drbd_determine_dev_size() (and the drbdmeta tool) aware
	 * of possible unused padding space in the on disk layout. */
	if (md->al_offset < 0) {
		if (md->bm_offset > md->al_offset)
			goto err;
		on_disk_al_sect = -md->al_offset;
		on_disk_bm_sect = md->al_offset - md->bm_offset;
	} else {
		if (md->al_offset != (4096 >> 9))
			goto err;
		if (md->bm_offset < md->al_offset + md->al_size_4k * (4096 >> 9))
			goto err;

		on_disk_al_sect = md->bm_offset - (4096 >> 9);
		on_disk_bm_sect = md->md_size_sect - md->bm_offset;
	}

	/* old fixed size meta data is exactly that: fixed. */
	if (md->meta_dev_idx >= 0) {
		if (md->bm_block_size != BM_BLOCK_SIZE_4k
		||  md->md_size_sect != (128 << 20 >> 9)
		||  md->al_offset != (4096 >> 9)
		||  md->bm_offset != (4096 >> 9) + (32768 >> 9)
		||  md->al_stripes != 1
		||  md->al_stripe_size_4k != (32768 >> 12))
			goto err;
	}

	if (capacity < md->md_size_sect)
		goto err;
	if (capacity - md->md_size_sect < drbd_md_first_sector(bdev))
		goto err;

	/* should be aligned, and at least 32k */
	if ((on_disk_al_sect & 7) || (on_disk_al_sect < (32768 >> 9)))
		goto err;

	/* should fit (for now: exactly) into the available on-disk space;
	 * overflow prevention is in check_activity_log_stripe_size() above. */
	if (on_disk_al_sect != md->al_size_4k * (4096 >> 9))
		goto err;

	/* again, should be aligned */
	if (md->bm_offset & 7)
		goto err;

	/* FIXME check for device grow with flex external meta data? */

	/* can the available bitmap space cover the last agreed device size? */
	if (on_disk_bm_sect < drbd_capacity_to_on_disk_bm_sect(
				md->effective_size, md))
		goto err;

	return 0;

err:
	drbd_err(device, "meta data offsets don't make sense: idx=%d bm_block_size=%d al_s=%u, al_sz4k=%u, al_offset=%d, bm_offset=%d, md_size_sect=%u, la_size=%llu, md_capacity=%llu\n",
			md->meta_dev_idx, md->bm_block_size,
			md->al_stripes, md->al_stripe_size_4k,
			md->al_offset, md->bm_offset, md->md_size_sect,
			(unsigned long long)md->effective_size,
			(unsigned long long)capacity);

	return -EINVAL;
}

__printf(2, 3)
static void drbd_err_and_skb_info(struct drbd_adm_ctx *adm_ctx, const char *format, ...)
{
	struct drbd_device *device = adm_ctx->device;
	va_list args;
	char *text;

	va_start(args, format);
	text = kvasprintf(GFP_ATOMIC, format, args);
	va_end(args);

	if (!text)
		return;

	drbd_err(device, "%s", text);
	drbd_adm_msg(adm_ctx, "%s", text);

	kfree(text);
}

static void decode_md_9(struct meta_data_on_disk_9 *on_disk, struct drbd_md *md)
{
	int i;

	md->effective_size = be64_to_cpu(on_disk->effective_size);
	md->current_uuid = be64_to_cpu(on_disk->current_uuid);
	md->prev_members = be64_to_cpu(on_disk->members);
	md->prev_features = be64_to_cpu(on_disk->features);
	md->device_uuid = be64_to_cpu(on_disk->device_uuid);
	md->md_size_sect = be32_to_cpu(on_disk->md_size_sect);
	md->al_offset = be32_to_cpu(on_disk->al_offset);

	md->bm_offset = be32_to_cpu(on_disk->bm_offset);

	md->flags = be32_to_cpu(on_disk->flags);

	md->max_peers = be32_to_cpu(on_disk->bm_max_peers);
	md->bm_block_size = be32_to_cpu(on_disk->bm_bytes_per_bit);
	md->node_id = be32_to_cpu(on_disk->node_id);
	md->al_stripes = be32_to_cpu(on_disk->al_stripes);
	md->al_stripe_size_4k = be32_to_cpu(on_disk->al_stripe_size_4k);
	md->history_ordered = md->prev_features & DRBD_MDFF_HISTORY_ORDERED ?
		min_t(u32, be32_to_cpu(on_disk->history_ordered), HISTORY_UUIDS) : 0;


	for (i = 0; i < DRBD_NODE_ID_MAX; i++) {
		struct drbd_peer_md *peer_md = &md->peers[i];
		unsigned long flags = be32_to_cpu(on_disk->peers[i].flags);
		s32 bitmap_index = be32_to_cpu(on_disk->peers[i].bitmap_index);

		if (bitmap_index != -1)
			flags |= MDF_HAVE_BITMAP;

		peer_md->bitmap_uuid = be64_to_cpu(on_disk->peers[i].bitmap_uuid);
		peer_md->bitmap_dagtag = be64_to_cpu(on_disk->peers[i].bitmap_dagtag);
		peer_md->flags = flags;
		peer_md->bitmap_index = bitmap_index;
		/* The origin of the bits on disk is not on disk. Reading the
		 * bitmap calls drbd_md_slot_emptied() for every empty slot,
		 * which is where this becomes true again.
		 */
		peer_md->placeholder_src = 0;
		peer_md->placeholder_src_complete = false;
	}
	for (i = 0; i < ARRAY_SIZE(on_disk->history_uuids); i++)
		md->history_uuids[i] = be64_to_cpu(on_disk->history_uuids[i]);

	BUILD_BUG_ON(ARRAY_SIZE(md->history_uuids) != ARRAY_SIZE(on_disk->history_uuids));

	memset(&md->cbt, 0, sizeof(md->cbt));
	md->cbt.bitmap_index = -1;
	if (md->prev_features & DRBD_MDFF_CBT) {
		md->cbt.id = be64_to_cpu(on_disk->cbt_bookmark.id);
		md->cbt.bitmap_uuid = be64_to_cpu(on_disk->cbt_bookmark.bitmap_uuid);
		md->cbt.bitmap_dagtag = be64_to_cpu(on_disk->cbt_bookmark.bitmap_dagtag);
		md->cbt.since = be64_to_cpu(on_disk->cbt_bookmark.since);
		/* only true while I/O stays suspended after the flush */
		md->cbt.flags = be32_to_cpu(on_disk->cbt_bookmark.flags) & ~CBT_BOOKMARK_FLUSHED;
		md->cbt.bitmap_index = be32_to_cpu(on_disk->cbt_bookmark.bitmap_index);
	}
}

/* Drop the peer flags which the DRBD that last wrote this meta data did not
 * understand. Such a DRBD preserves a flag without updating its value, so the
 * value we read is not necessarily current. This protects against downgrade -
 * upgrade sequences.
 *
 * MDF_PEER_BITMAP_AUTHORITATIVE goes the other way: a writer that did not
 * maintain it may have set bits for blocks the peer lacks without recording
 * that, so every standing bit counts as such.
 */
static void distrust_unsupported_peer_flags(struct drbd_device *device, struct drbd_md *md)
{
	u64 nodes = 0;
	int i;

	if (!(md->prev_features & DRBD_MDFF_BITMAP_AUTHORITATIVE)) {
		for (i = 0; i < DRBD_NODE_ID_MAX; i++) {
			struct drbd_peer_md *peer_md = &md->peers[i];

			if (!test_bit(__MDF_HAVE_BITMAP, &peer_md->flags))
				continue;
			if (!test_and_set_bit(__MDF_PEER_BITMAP_AUTHORITATIVE, &peer_md->flags))
				nodes |= NODE_MASK(i);
		}
		if (nodes)
			drbd_info(device, "Meta data written without the bitmap provenance feature; "
				  "all out-of-sync bits toward node(s) 0x%llX count as set with reason\n",
				  nodes);
		nodes = 0;
	}

	if (md->prev_features & DRBD_MDFF_DIVERGENCE_BITMAP)
		return;

	for (i = 0; i < DRBD_NODE_ID_MAX; i++) {
		struct drbd_peer_md *peer_md = &md->peers[i];

		if (!test_and_clear_bit(__MDF_PEER_DIVERGENCE_BITMAP, &peer_md->flags))
			continue;

		/* A slot without a bitmap of its own is a divergence bitmap in
		 * any case, so clearing the flag changes nothing there. Report
		 * only the slots where it makes a difference.
		 */
		if (test_bit(__MDF_HAVE_BITMAP, &peer_md->flags))
			nodes |= NODE_MASK(i);
	}

	if (nodes)
		drbd_info(device, "Meta data written without the divergence bitmap feature; "
			  "not trusting MDF_PEER_DIVERGENCE_BITMAP of node(s) 0x%llX\n", nodes);
}

/* A slot without a bitmap needs no divergence flag: is_divergence_bitmap() is
 * true for it regardless, and a day0 slot must keep flags == 0.
 */
static void drop_divergence_flag_without_bitmap(struct drbd_md *md)
{
	int i;

	for (i = 0; i < DRBD_NODE_ID_MAX; i++) {
		struct drbd_peer_md *peer_md = &md->peers[i];

		if (!test_bit(__MDF_HAVE_BITMAP, &peer_md->flags))
			clear_bit(__MDF_PEER_DIVERGENCE_BITMAP, &peer_md->flags);
	}
}

/* Make all non-zero day0 slots agree with the one drbd_day0_node_id() picks,
 * so that forget-peer cannot copy a disagreeing value into a forgotten slot.
 *
 * Slots at 0 are left alone: before the first UUID bump all of them are, and
 * the bump fills them all with the same UUID.
 *
 * A day0 slot has no bitmap of its own, so this changes no bitmap. A returning
 * node whose current UUID is one of the overwritten values no longer finds it
 * here; it can still match by our history, otherwise the handshake no longer
 * relates it.
 */
static void repair_day0_slots(struct drbd_device *device, struct drbd_md *md)
{
	int day0 = drbd_day0_node_id(md, -1);
	u64 day0_uuid, nodes = 0;
	int node_id;

	if (day0 == -1 || !md->peers[day0].bitmap_uuid)
		return;
	day0_uuid = md->peers[day0].bitmap_uuid;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		struct drbd_peer_md *peer_md = &md->peers[node_id];

		if (!drbd_is_day0_slot(md, node_id) || !peer_md->bitmap_uuid ||
		    (peer_md->bitmap_uuid & ~UUID_PRIMARY) == (day0_uuid & ~UUID_PRIMARY))
			continue;
		peer_md->bitmap_uuid = day0_uuid;
		peer_md->bitmap_dagtag = md->peers[day0].bitmap_dagtag;
		nodes |= NODE_MASK(node_id);
	}

	if (nodes)
		drbd_warn(device, "Unallocated peer slot(s) of node(s) 0x%llX did not hold the day0 UUID %016llX; reset them to it\n",
			  nodes, (unsigned long long)day0_uuid);
}

/* No node tracks itself, so its own slot holds no bitmap UUID. A tool that
 * wrote meta data before the node id was known (drbdmeta set-gi --node-id
 * <self>) can have put one there. The node then reports it to its peers in
 * its own slot, and a sync source waits for that slot to read 0 before it
 * declares the resync finished.
 */
static void clear_own_slot(struct drbd_device *device, struct drbd_md *md, int my_node_id)
{
	struct drbd_peer_md *peer_md = &md->peers[my_node_id];

	if (!peer_md->bitmap_uuid)
		return;
	drbd_warn(device, "Own peer slot (node %d) held bitmap UUID %016llX; cleared it\n",
		  my_node_id, (unsigned long long)peer_md->bitmap_uuid);
	drbd_set_peer_bitmap_uuid(peer_md, 0, 0);
}

static void decode_magic(struct meta_data_on_disk_9 *on_disk, u32 *magic, u32 *flags)
{
	/* magic and flags are in at the same offsets in 8.4 and 9 */
	*magic = be32_to_cpu(on_disk->magic);
	*flags = be32_to_cpu(on_disk->flags);
}

static
int drbd_md_decode(struct drbd_adm_ctx *adm_ctx,
		   struct drbd_backing_dev *bdev,
		   void *buffer)
{
	struct drbd_device *device = adm_ctx->device;
	u32 magic, flags;
	int i, rv = NO_ERROR;
	int my_node_id = device->resource->res_opts.node_id;

	decode_magic(buffer, &magic, &flags);
	if ((magic == DRBD_MD_MAGIC_09 && !(flags & MDF_AL_CLEAN)) ||
	    magic == DRBD_MD_MAGIC_84_UNCLEAN ||
	    (magic == DRBD_MD_MAGIC_08 && !(flags & MDF_AL_CLEAN))) {
		/* btw: that's Activity Log clean, not "all" clean. */
		drbd_err_and_skb_info(adm_ctx,
				"Found unclean meta data. Did you \"drbdadm apply-al\"?\n");
		rv = ERR_MD_UNCLEAN;
		goto err;
	}
	rv = ERR_MD_INVALID;
	if (magic != DRBD_MD_MAGIC_09 && magic !=
	    DRBD_MD_MAGIC_84_UNCLEAN && magic !=  DRBD_MD_MAGIC_08) {
		if (magic == DRBD_MD_MAGIC_07)
			drbd_err_and_skb_info(adm_ctx,
				"Found old meta data magic. Did you \"drbdadm create-md\"?\n");
		else
			drbd_err_and_skb_info(adm_ctx,
				"Meta data magic not found. Did you \"drbdadm create-md\"?\n");
		goto err;
	}

	if (magic == DRBD_MD_MAGIC_09) {
		clear_bit(LEGACY_84_MD, &device->flags);
		decode_md_9(buffer, &bdev->md);
		if (bdev->md.node_id != -1 && bdev->md.node_id != my_node_id) {
			drbd_err_and_skb_info(adm_ctx,
					      "ambiguous node id: meta-data: %d, config: %d\n",
					      bdev->md.node_id, my_node_id);
			goto err;
		}
		distrust_unsupported_peer_flags(device, &bdev->md);
		drop_divergence_flag_without_bitmap(&bdev->md);
		clear_own_slot(device, &bdev->md, my_node_id);
		repair_day0_slots(device, &bdev->md);
	} else {
		if (!device->resource->res_opts.drbd8_compat_mode) {
			drbd_err_and_skb_info(adm_ctx,
				"Found old meta data magic. Did you \"drbdadm create-md\"?\n");
			goto err;
		}
		set_bit(LEGACY_84_MD, &device->flags);
		drbd_md_decode_84(buffer, &bdev->md, my_node_id);
		if (bdev->md.bm_block_size != BM_BLOCK_SIZE_4k) {
			drbd_err_and_skb_info(adm_ctx,
				"unexpected bm_bytes_per_bit: %u (expected %u)\n",
				bdev->md.bm_block_size, BM_BLOCK_SIZE_4k);
			goto err;
		}
	}

	if (!is_power_of_2(bdev->md.bm_block_size)
	|| bdev->md.bm_block_size < BM_BLOCK_SIZE_MIN
	|| bdev->md.bm_block_size > BM_BLOCK_SIZE_MAX) {
		drbd_err_and_skb_info(adm_ctx,
			"unexpected bm_bytes_per_bit: %u (expected power of 2 in [%u..%u])\n",
			bdev->md.bm_block_size, BM_BLOCK_SIZE_MIN, BM_BLOCK_SIZE_MAX);
		goto err;
	}
	bdev->md.bm_block_shift = ilog2(bdev->md.bm_block_size);

	if (check_activity_log_stripe_size(device, &bdev->md))
		goto err;
	if (check_offsets_and_sizes(device, bdev))
		goto err;

	for (i = 0; i < DRBD_NODE_ID_MAX; i++) {
		struct drbd_peer_md *peer_md = &bdev->md.peers[i];

		if (peer_md->bitmap_index == -1)
			continue;
		if (i == my_node_id) {
			drbd_err_and_skb_info(adm_ctx, "my own node id (%d) should not have a bitmap index (%d)\n",
				my_node_id, peer_md->bitmap_index);
			goto err;
		}
		if (peer_md->bitmap_index < -1 || peer_md->bitmap_index >= bdev->md.max_peers) {
			drbd_err_and_skb_info(adm_ctx, "peer node id %d: bitmap index (%d) exceeds allocated bitmap slots (%d)\n",
				i, peer_md->bitmap_index, bdev->md.max_peers);
			goto err;
		}
		/* maybe: for each bitmap_index != -1, create a connection object
		 * with peer_node_id = i, unless already present. */
	}

	if (bdev->md.cbt.flags & CBT_BOOKMARK_IN_USE) {
		int cbt_index = bdev->md.cbt.bitmap_index;
		bool taken = cbt_index < 0 || cbt_index >= bdev->md.max_peers;

		for (i = 0; i < DRBD_NODE_ID_MAX && !taken; i++)
			taken = bdev->md.peers[i].bitmap_index == cbt_index;
		if (taken) {
			drbd_err_and_skb_info(adm_ctx,
				"changed block tracking: bitmap index (%d) is invalid or owned by a peer\n",
				cbt_index);
			goto err;
		}
	}

	rv = NO_ERROR;

err:
	return rv;
}

/**
 * drbd_md_read() - Reads in the meta data super block
 * @adm_ctx:	DRBD config context.
 * @bdev:	Device from which the meta data should be read in.
 *
 * Return NO_ERROR on success, and an enum drbd_ret_code in case
 * something goes wrong.
 *
 * Called exactly once during drbd_adm_attach(), while still being D_DISKLESS,
 * even before @bdev is assigned to @device->ldev.
 */
static int drbd_md_read(struct drbd_adm_ctx *adm_ctx, struct drbd_backing_dev *bdev)
{
	struct drbd_device *device = adm_ctx->device;
	void *buffer;
	int rv;

	if (device->disk_state[NOW] != D_DISKLESS)
		return ERR_DISK_CONFIGURED;

	/* First, figure out where our meta data superblock is located,
	 * and read it. */
	/* @bdev is not published yet. */
	bdev->md.meta_dev_idx = rcu_dereference_protected(bdev->disk_conf, 1)->meta_dev_idx;
	bdev->md.md_offset = drbd_md_ss(bdev);
	/* Even for (flexible or indexed) external meta data,
	 * initially restrict us to the 4k superblock for now.
	 * Affects the paranoia out-of-range access check in drbd_md_sync_page_io(). */
	bdev->md.md_size_sect = 8;

	drbd_dax_open(bdev);
	if (drbd_md_dax_active(bdev)) {
		drbd_info(device, "meta-data IO uses: dax-pmem\n");
		rv = drbd_md_decode(adm_ctx, bdev, drbd_dax_md_addr(bdev));
		if (rv != NO_ERROR)
			return rv;
		if (drbd_dax_map(bdev))
			return ERR_IO_MD_DISK;
		return NO_ERROR;
	}
	drbd_info(device, "meta-data IO uses: blk-bio\n");

	buffer = drbd_md_get_buffer(device, __func__);
	if (!buffer)
		return ERR_NOMEM;

	if (drbd_md_sync_page_io(device, bdev, bdev->md.md_offset,
				 REQ_OP_READ)) {
		/* NOTE: can't do normal error processing here as this is
		   called BEFORE disk is attached */
		drbd_err_and_skb_info(adm_ctx, "Error while reading metadata.\n");
		rv = ERR_IO_MD_DISK;
		goto err;
	}

	rv = drbd_md_decode(adm_ctx, bdev, buffer);
 err:
	drbd_md_put_buffer(device);

	return rv;
}

/* May this node restore the quorum it had when it last wrote its meta data?
 *
 * Only if every other node of that membership is an intentionally diskless
 * node. Those never vote in calc_quorum(), they only act as tie-breakers, and
 * a tie-breaker can not create quorum, it can only preserve an existing one.
 * So this node was quorate on its own, which is what RESTORE_QUORUM restores.
 *
 * A peer we hold a bitmap slot for, or that we have ever seen with a disk, is
 * a voter. Unknown nodes count as voters as well.
 */
static bool may_restore_quorum(struct drbd_device *device)
{
	const u64 me = NODE_MASK(device->resource->res_opts.node_id);
	u64 others = device->ldev->md.prev_members & ~me;
	int node_id;

	if (!(device->ldev->md.prev_members & me))
		return false;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		if (!(others & NODE_MASK(node_id)))
			continue;
		if (test_bit(__MDF_HAVE_BITMAP, &device->ldev->md.peers[node_id].flags) ||
		    test_bit(__MDF_PEER_DEVICE_SEEN, &device->ldev->md.peers[node_id].flags))
			return false;
	}

	return true;
}

int drbd_adm_attach(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_device *device;
	struct drbd_resource *resource;
	int err, retcode = NO_ERROR;
	enum determine_dev_size dd;
	enum drbd_disk_state ds;
	sector_t min_md_device_sectors;
	struct drbd_backing_dev *nbc; /* new_backing_conf */
	struct drbd_bitmap *bitmap = NULL; /* unpublished until bm_pages is wired up */
	bool published_bitmap = false;
	sector_t backing_disk_max_sectors;
	struct drbd_disk_conf *new_disk_conf = NULL, *disk_conf;
	enum drbd_state_rv rv;
	struct drbd_peer_device *peer_device;
	unsigned int slots_needed = 0;
	bool have_conf_update = false;
	bool al_updates;

	device = adm_ctx->device;
	resource = device->resource;
	if (mutex_lock_interruptible(&resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}

	/* allocation not in the IO path, drbdsetup context */
	nbc = kzalloc_obj(struct drbd_backing_dev);
	if (!nbc) {
		retcode = ERR_NOMEM;
		goto fail;
	}
	spin_lock_init(&nbc->md.uuid_lock);

	new_disk_conf = kzalloc_obj(struct drbd_disk_conf);
	if (!new_disk_conf) {
		retcode = ERR_NOMEM;
		goto fail;
	}
	RCU_INIT_POINTER(nbc->disk_conf, new_disk_conf);

	drbd_set_disk_conf_defaults(new_disk_conf);
	err = drbd_adm_overlay_disk_conf(adm_ctx, new_disk_conf);
	if (err) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto fail;
	}

	if (new_disk_conf->meta_dev_idx < DRBD_MD_INDEX_FLEX_INT) {
		retcode = ERR_MD_IDX_INVALID;
		goto fail;
	}

	lock_all_resources();
	retcode = drbd_resync_after_valid(device, new_disk_conf->resync_after);
	unlock_all_resources();
	if (retcode != NO_ERROR)
		goto fail;

	retcode = open_backing_devices(device, new_disk_conf, nbc);
	if (retcode != NO_ERROR)
		goto fail;

	if ((nbc->backing_bdev == nbc->md_bdev) !=
	    (new_disk_conf->meta_dev_idx == DRBD_MD_INDEX_INTERNAL ||
	     new_disk_conf->meta_dev_idx == DRBD_MD_INDEX_FLEX_INT)) {
		retcode = ERR_MD_IDX_INVALID;
		goto fail;
	}

	/* if you want to reconfigure, please tear down first */
	if (device->disk_state[NOW] > D_DISKLESS) {
		retcode = ERR_DISK_CONFIGURED;
		goto fail;
	}
	/* It may just now have detached because of IO error.  Make sure
	 * drbd_ldev_destroy is done already, we may end up here very fast,
	 * e.g. if someone calls attach from the on-io-error handler,
	 * to realize a "hot spare" feature (not that I'd recommend that) */
	wait_event(device->misc_wait, !test_bit(GOING_DISKLESS, &device->flags));

	/* make sure there is no leftover from previous force-detach attempts */
	clear_bit(FORCE_DETACH, &device->flags);

	/* and no leftover from previously aborted resync or verify, either */
	for_each_peer_device(peer_device, device) {
		while (atomic_read(&peer_device->rs_pending_cnt)) {
			drbd_info_ratelimit(peer_device, "wait for rs_pending_cnt to clear\n");
			if (schedule_timeout_interruptible(HZ / 10)) {
				retcode = ERR_INTR;
				goto fail;
			}
		}

		peer_device->rs_total = 0;
		peer_device->rs_failed = 0;
	}

	/* Read our meta data super block early.
	 * This also sets other on-disk offsets.
	 */
	retcode = drbd_md_read(adm_ctx, nbc);
	if (retcode != NO_ERROR)
		goto fail;

	if (device->bitmap) {
		drbd_err_and_skb_info(adm_ctx, "already has a bitmap, this should not happen\n");
		retcode = ERR_INVALID_REQUEST;
		goto fail;
	}

	if (new_disk_conf->d_bitmap) {
		/* ldev_safe: attach path, allocating bitmap. */
		bitmap = drbd_bm_alloc(nbc->md.max_peers, nbc->md.bm_block_shift);
		if (!bitmap) {
			retcode = ERR_NOMEM;
			goto fail;
		}
	} else {
		if (!list_empty(&resource->connections)) {
			drbd_err_and_skb_info(adm_ctx,
				"Disabling bitmap allocation with peers defined is not allowed");
			retcode = ERR_INVALID_REQUEST;
			goto fail;
		}
		/* Without a bitmap no write gets tracked. */
		if (nbc->md.cbt.flags & CBT_BOOKMARK_IN_USE)
			nbc->md.cbt.flags |= CBT_BOOKMARK_INVALID;
	}
	device->last_bm_block_shift = nbc->md.bm_block_shift;

	sanitize_disk_conf(device, new_disk_conf, nbc);

	backing_disk_max_sectors = drbd_get_max_capacity(device, nbc, true);
	if (backing_disk_max_sectors < new_disk_conf->disk_size) {
		drbd_err_and_skb_info(adm_ctx, "max capacity %llu smaller than disk size %llu\n",
			(unsigned long long) backing_disk_max_sectors,
			(unsigned long long) new_disk_conf->disk_size);
		retcode = ERR_DISK_TOO_SMALL;
		goto fail;
	}

	if (new_disk_conf->meta_dev_idx < 0) {
		/* at least one MB, otherwise it does not make sense */
		min_md_device_sectors = (2<<10);
	} else {
		min_md_device_sectors =
			(128 << 20 >> 9) * ((sector_t)new_disk_conf->meta_dev_idx + 1);
	}

	if (drbd_get_capacity(nbc->md_bdev) < min_md_device_sectors) {
		retcode = ERR_MD_DISK_TOO_SMALL;
		drbd_warn(device, "refusing attach: md-device too small, "
		     "at least %llu sectors needed for this meta-disk type\n",
		     (unsigned long long) min_md_device_sectors);
		goto fail;
	}

	/* Make sure the new disk is big enough
	 * (we may currently be R_PRIMARY with no local disk...) */
	if (backing_disk_max_sectors <
	    get_capacity(device->vdisk)) {
		drbd_err_and_skb_info(adm_ctx,
			"Current (diskless) capacity %llu, cannot attach smaller (%llu) disk\n",
			(unsigned long long)get_capacity(device->vdisk),
			(unsigned long long)backing_disk_max_sectors);
		retcode = ERR_DISK_TOO_SMALL;
		goto fail;
	}

	nbc->known_size = drbd_get_capacity(nbc->backing_bdev);

	drbd_suspend_io(device, READ_AND_WRITE);
	wait_event(resource->barrier_wait, !barrier_pending(resource));
	for_each_peer_device(peer_device, device)
		wait_event(device->misc_wait,
			   (!atomic_read(&peer_device->ap_pending_cnt) ||
			    drbd_suspended(device)));
	/* and for other previously queued resource work */
	drbd_flush_workqueue(&resource->work);

	rv = stable_state_change(resource,
		change_disk_state(device, D_ATTACHING, CS_VERBOSE | CS_SERIALIZE, "attach", NULL));
	retcode = (enum drbd_ret_code)rv;
	if (rv >= SS_SUCCESS)
		update_resource_dagtag(resource, nbc);
	drbd_resume_io(device);
	if (rv < SS_SUCCESS)
		goto fail;

	if (!get_ldev_if_state(device, D_ATTACHING))
		goto force_diskless;

	drbd_info(device, "Maximum number of peer devices = %u\n", nbc->md.max_peers);

	mutex_lock(&resource->conf_update);
	have_conf_update = true;

	/* Make sure the local node id matches or is unassigned */
	if (nbc->md.node_id != -1 && nbc->md.node_id != resource->res_opts.node_id) {
		drbd_err_and_skb_info(adm_ctx, "Local node id %d differs from local "
			 "node id %d on device\n",
			 resource->res_opts.node_id,
			 nbc->md.node_id);
		retcode = ERR_INVALID_REQUEST;
		goto force_diskless_dec;
	}

	/* Make sure no bitmap slot has our own node id.
	 * If we are operating in "drbd 8 compatibility mode", the node ID is
	 * not yet initialized at this point, so just ignore this check.
	 */
	if (resource->res_opts.node_id != -1 &&
	    nbc->md.peers[resource->res_opts.node_id].bitmap_index != -1) {
		drbd_err_and_skb_info(adm_ctx, "There is a bitmap for my own node id (%d)\n",
			 resource->res_opts.node_id);
		retcode = ERR_INVALID_REQUEST;
		goto force_diskless_dec;
	}

	/* Make sure we have a bitmap slot for each peer id */
	for_each_peer_device(peer_device, device) {
		struct drbd_connection *connection = peer_device->connection;
		int bitmap_index;

		if (peer_device->bitmap_index != -1) {
			drbd_err_and_skb_info(adm_ctx,
					"ASSERTION FAILED bitmap_index %d during attach, expected -1\n",
					peer_device->bitmap_index);
		}

		bitmap_index = nbc->md.peers[connection->peer_node_id].bitmap_index;
		if (want_bitmap(peer_device)) {
			if (bitmap_index != -1)
				peer_device->bitmap_index = bitmap_index;
			else
				slots_needed++;
		} else if (bitmap_index != -1) {
			/* Pretend in core that there is not bitmap for that peer,
			   in the on disk meta-data we keep it until it is de-allocated
			   with forget-peer */
			clear_bit(__MDF_HAVE_BITMAP,
				  &nbc->md.peers[connection->peer_node_id].flags);
		}
	}
	if (slots_needed) {
		int slots_available = nbc->md.max_peers - used_bitmap_slots(nbc);

		if (slots_needed > slots_available) {
			drbd_err_and_skb_info(adm_ctx, "Not enough free bitmap "
				 "slots (available=%d, needed=%d)\n",
				 slots_available,
				 slots_needed);
			retcode = ERR_INVALID_REQUEST;
			goto force_diskless_dec;
		}
		for_each_peer_device(peer_device, device) {
			if (peer_device->bitmap_index != -1 || !want_bitmap(peer_device))
				continue;

			err = allocate_bitmap_index(peer_device, nbc);
			if (err) {
				retcode = ERR_INVALID_REQUEST;
				goto force_diskless_dec;
			}
		}
	}

	/* Assign the local node id (if not assigned already) */
	nbc->md.node_id = resource->res_opts.node_id;

	if (resource->role[NOW] == R_PRIMARY && device->exposed_data_uuid &&
	    (device->exposed_data_uuid & ~UUID_PRIMARY) !=
	    (nbc->md.current_uuid & ~UUID_PRIMARY)) {
		int data_present = false;

		for_each_peer_device(peer_device, device) {
			if (peer_device->disk_state[NOW] == D_UP_TO_DATE)
				data_present = true;
		}
		if (!data_present) {
			drbd_err_and_skb_info(adm_ctx,
				"Can only attach to data with current UUID=%016llX\n",
				(unsigned long long)device->exposed_data_uuid);
			retcode = ERR_DATA_NOT_CURRENT;
			goto force_diskless_dec;
		}
	}

	/* Since we are diskless, fix the activity log first... */
	if (drbd_check_al_size(device, new_disk_conf)) {
		retcode = ERR_NOMEM;
		goto force_diskless_dec;
	}

	/* Point of no return reached.
	 * Devices and memory are no longer released by error cleanup below.
	 * now device takes over responsibility, and the state engine should
	 * clean it up somewhere.  */
	D_ASSERT(device, device->ldev == NULL);
	device->ldev = nbc;
	nbc = NULL;
	/* A cbt-flush of the previous disk says nothing about this one. */
	clear_bit(CBT_BITMAPS_FLUSHED, &device->flags);
	new_disk_conf = NULL;
	drbd_resource_update_rx_alignment(device->resource);

	if (drbd_md_dax_active(device->ldev)) {
		/* The on-disk activity log is always initialized with the
		 * non-pmem format. We have now decided to access it using
		 * dax, so re-initialize it appropriately. */
		if (drbd_dax_al_initialize(device)) {
			retcode = ERR_IO_MD_DISK;
			goto force_diskless_dec;
		}
	}

	mutex_unlock(&resource->conf_update);
	have_conf_update = false;

	/* Replacing disk_conf takes adm_mutex or get_ldev(), which fails while
	 * the disk is attaching.
	 */
	disk_conf = rcu_dereference_protected(device->ldev->disk_conf,
					      lockdep_is_held(&resource->adm_mutex));

	lock_all_resources();
	retcode = drbd_resync_after_valid(device, disk_conf->resync_after);
	if (retcode != NO_ERROR) {
		unlock_all_resources();
		goto force_diskless_dec;
	}

	/* Reset the "barriers don't work" bits here, then force meta data to
	 * be written, to ensure we determine if barriers are supported. */
	assign_bit(MD_NO_FUA, &device->flags, !disk_conf->md_flushes);

	drbd_resync_after_changed(device);
	drbd_bump_write_ordering(resource, device->ldev, WO_BIO_BARRIER);
	unlock_all_resources();

	/* Prevent shrinking of consistent devices ! */
	{
	unsigned long long nsz = drbd_new_dev_size(device, 0, disk_conf->disk_size, 0);
	unsigned long long eff = device->ldev->md.effective_size;

	if (drbd_md_test_flag(device->ldev, MDF_CONSISTENT) && nsz < eff) {
		if (nsz == disk_conf->disk_size) {
			drbd_warn(device, "truncating a consistent device during attach (%llu < %llu)\n", nsz, eff);
		} else {
			drbd_warn(device, "refusing to truncate a consistent device (%llu < %llu)\n", nsz, eff);
			drbd_adm_msg(adm_ctx,
				"To-be-attached device has last effective > current size, and is consistent\n"
				"(%llu > %llu sectors). Refusing to attach.", eff, nsz);
			retcode = ERR_IMPLICIT_SHRINK;
			goto force_diskless_dec;
		}
	}
	}

	if (drbd_md_test_flag(device->ldev, MDF_HAVE_QUORUM) &&
	    drbd_md_test_flag(device->ldev, MDF_WAS_UP_TO_DATE) &&
	    may_restore_quorum(device))
		set_bit(RESTORE_QUORUM, &device->flags);

	assign_bit(CRASHED_PRIMARY, &device->flags,
		   drbd_md_test_flag(device->ldev, MDF_CRASHED_PRIMARY) &&
		   !(resource->role[NOW] == R_PRIMARY && resource->susp_nod[NOW]) &&
		   !device->exposed_data_uuid && !drbd_gen_obligation_outstanding(device));

	if (drbd_md_test_flag(device->ldev, MDF_PRIMARY_LOST_QUORUM) &&
	    !device->have_quorum[NOW])
		set_bit(PRIMARY_LOST_QUORUM, &device->flags);

	device->read_cnt = 0;
	device->writ_cnt = 0;

	drbd_reconsider_queue_parameters(device, device->ldev);

	/* If I am currently not R_PRIMARY,
	 * but meta data primary indicator is set,
	 * I just now recover from a hard crash,
	 * and have been R_PRIMARY before that crash.
	 *
	 * Now, if I had no connection before that crash
	 * (have been degraded R_PRIMARY), chances are that
	 * I won't find my peer now either.
	 *
	 * In that case, and _only_ in that case,
	 * we use the degr-wfc-timeout instead of the default,
	 * so we can automatically recover from a crash of a
	 * degraded but active "cluster" after a certain timeout.
	 */
	for_each_peer_device(peer_device, device) {
		clear_bit(USE_DEGR_WFC_T, peer_device->flags);
		if (resource->role[NOW] != R_PRIMARY &&
		    drbd_md_test_flag(device->ldev, MDF_PRIMARY_IND) &&
		    !drbd_md_test_peer_flag(peer_device, __MDF_PEER_CONNECTED))
			set_bit(USE_DEGR_WFC_T, peer_device->flags);
	}
	/*
	 * 8.4 userspace attaches before it connects, so there is no peer
	 * device yet. Remember it for adm_new_connection(), as 8.4 kept it
	 * on the device until the handshake.
	 */
	assign_bit(DEGR_WFC_T_84, &device->flags,
		   test_bit(LEGACY_84_MD, &device->flags) &&
		   list_empty(&device->peer_devices) &&
		   resource->role[NOW] != R_PRIMARY &&
		   drbd_md_test_flag(device->ldev, MDF_PRIMARY_IND) &&
		   !test_bit(__MDF_PEER_CONNECTED,
			     &drbd_md_peer_84(&device->ldev->md)->flags));

	/* Load on-disk tracking bits before peers' advertised sizes can
	 * influence the computed device size.
	 *
	 * old_size is the number of sectors for which the on-disk bitmap
	 * carries meaningful content.  Use min_not_zero() so that:
	 *   - day0 attach (md->effective_size == 0, device already live at
	 *     dev_size via a diskless connection): old_size = dev_size, reading
	 *     whatever bitmap the metadata preparer wrote (all-set for full
	 *     sync, or a day0 tracking bitmap for inception-based resync).
	 *   - normal re-attach: old_size = min(md_size, dev_size), so any
	 *     gap between md_size and dev_size (e.g. a peer ran resize while
	 *     this node was diskless) is covered by drbd_determine_dev_size()
	 *     below with bits SET, rather than by whatever happens to be on
	 *     disk at that offset.
	 */
	{
		sector_t md_size = device->ldev->md.effective_size;
		sector_t dev_size = get_capacity(device->vdisk);
		sector_t old_size = min_not_zero(md_size, dev_size);

		/* old_size == 0 means no prior history exists (first-ever attach
		 * before any connection): skip the read and let
		 * drbd_determine_dev_size() below allocate and initialise the
		 * bitmap fresh.
		 */
		if (old_size > 0 && bitmap) {
			_drbd_bm_lock(device, bitmap, NULL, __func__, BM_LOCK_ALL);
			err = drbd_bm_resize(device, bitmap, old_size, false);
			_drbd_bm_unlock(device, bitmap);
			if (err) {
				retcode = ERR_NOMEM_BITMAP;
				goto force_diskless_dec;
			}

			/* Publish only after bm_pages is populated. */
			smp_store_release(&device->bitmap, bitmap);
			bitmap = NULL;
			published_bitmap = true;

			err = drbd_bitmap_io(device, &drbd_bm_read,
					     "read from attaching", BM_LOCK_ALL,
					     NULL);
			if (err) {
				retcode = ERR_IO_MD_DISK;
				goto force_diskless_dec;
			}
		} else if (bitmap) {
			/* old_size == 0: no prior bitmap to read.
			 * drbd_determine_dev_size() below resizes via
			 * device->bitmap, so we have to publish here.  The
			 * window during which device->bitmap is non-NULL with
			 * bm_pages == NULL is quiescent (D_ATTACHING, no peer
			 * connected, no IO touching the bitmap).
			 */
			smp_store_release(&device->bitmap, bitmap);
			bitmap = NULL;
			published_bitmap = true;
		}
	}

	/* Determine the final device size, growing [old_size, new_size].
	 * Normally new-region bits are SET (new territory, needs resync).
	 * Exception: if the backing device guarantees zeroes for all new
	 * allocations (discard_zeroes_if_aligned) and the device has a real
	 * UUID (not just-created), the new region may be known-clean:
	 *
	 *   Path A -- device was UpToDate before detach: no dirty data, new
	 *             space on a zero-guarantee backend is safe to skip.
	 *
	 *   Path B -- device was NOT UpToDate, but all per-peer bitmap UUIDs
	 *             and all history UUIDs are zero: this is a day0 volume
	 *             that has never diverged from any peer; new space is
	 *             guaranteed zeroed by the backend.  Requires
	 *             rs_discard_granularity to be explicitly configured
	 *             (non-zero), because discard_zeroes_if_aligned defaults
	 *             to 1 on all devices -- without an explicit thin-
	 *             provisioning opt-in the new-region content is not
	 *             guaranteed clean.
	 *
	 * In both cases pass DDSF_NO_RESYNC to leave the new-region bits
	 * clear rather than marking them dirty.
	 *
	 * The on-disk bitmap is written here if la_size_changed; the
	 * in-memory bitmap is already correct:
	 *   [0, old_size]        loaded from disk above
	 *   [old_size, new_size] SET or clear depending on ddsf
	 */
	{
		enum dds_flags ddsf = 0;
		bool dzoia;
		u32 rs_discard_granularity;

		rcu_read_lock();
		dzoia = rcu_dereference(device->ldev->disk_conf)->discard_zeroes_if_aligned;
		rs_discard_granularity =
			rcu_dereference(device->ldev->disk_conf)->rs_discard_granularity;
		rcu_read_unlock();

		if (dzoia &&
		    (device->ldev->md.current_uuid & ~UUID_PRIMARY) != UUID_JUST_CREATED) {
			const char *reason = NULL;

			if (drbd_md_test_flag(device->ldev, MDF_WAS_UP_TO_DATE)) {
				reason = "was UpToDate";
			} else if (rs_discard_granularity) {
				/* Path B: check that all bitmap and history UUIDs are zero */
				bool all_zero = true;
				int i;

				for (i = 0; i < DRBD_NODE_ID_MAX && all_zero; i++)
					if (device->ldev->md.peers[i].bitmap_uuid)
						all_zero = false;
				for (i = 0; i < HISTORY_UUIDS && all_zero; i++)
					if (device->ldev->md.history_uuids[i])
						all_zero = false;

				if (all_zero)
					reason = "day0 volume (all bitmap and history UUIDs zero)";
			}

			if (reason) {
				drbd_info(device, "%s, new region assumed zeroed\n", reason);
				ddsf = DDSF_NO_RESYNC;
			}
		}

		dd = drbd_determine_dev_size(device, 0, ddsf, NULL);
	}
	if (dd == DS_ERROR) {
		retcode = ERR_NOMEM_BITMAP;
		goto force_diskless_dec;
	} else if (dd == DS_GREW) {
		for_each_peer_device(peer_device, device)
			set_bit(RESYNC_AFTER_NEG, peer_device->flags);
	}

	/* No activity log record of the crash window: every region may differ
	 * from any peer, in every slot -- an unallocated one tracks day 0.
	 */
	/* MDF_PRIMARY_IND: a clean shutdown clears it, MDF_CRASHED_PRIMARY may
	 * stay set, so this runs on the first attach after the crash only.
	 */
	/* Without a bitmap there is nothing to set; skip rather than claim a
	 * FullSync in the log that drbd_bitmap_io() then does not do.
	 */
	if (device->bitmap &&
	    test_bit(CRASHED_PRIMARY, &device->flags) &&
	    drbd_md_test_flag(device->ldev, MDF_PRIMARY_IND) &&
	    drbd_md_test_flag(device->ldev, MDF_AL_DISABLED)) {
		drbd_info(device, "AL disabled at crash: all blocks out of sync (aka FullSync)\n");
		if (drbd_bitmap_io(device, &drbd_bmio_set_all_n_write,
			"set_all_n_write from attaching", BM_LOCK_ALL, NULL)) {
			retcode = ERR_IO_MD_DISK;
			goto force_diskless_dec;
		}
	}

	for_each_peer_device(peer_device, device) {
		if (drbd_md_test_peer_flag(peer_device, __MDF_PEER_FULL_SYNC)) {
			drbd_info(peer_device, "Assuming that all blocks are out of sync "
				  "(aka FullSync)\n");
			if (drbd_bitmap_io(device, &drbd_bmio_set_n_write,
				"set_n_write from attaching", BM_LOCK_ALL | BM_LOCK_SINGLE_SLOT,
				peer_device)) {
				retcode = ERR_IO_MD_DISK;
				goto force_diskless_dec;
			}
		}
	}

	/* The activity log replay (drbdmeta apply-al) marked the crash window
	 * out of sync toward every peer; any of them may lack any of it.
	 */
	if (test_bit(CRASHED_PRIMARY, &device->flags) &&
	    drbd_md_test_flag(device->ldev, MDF_PRIMARY_IND))
		drbd_md_set_bitmaps_authoritative(device);

	drbd_try_suspend_al(device); /* IO is still suspended here... */

	/* Not drbd_update_mdf_al_disabled(): its get_ldev() fails at
	 * D_ATTACHING, leaving the flag at the previous session's value.
	 */
	rcu_read_lock();
	al_updates = rcu_dereference(device->ldev->disk_conf)->al_updates;
	rcu_read_unlock();
	__update_mdf_al_disabled(device, al_updates, NOW);

	/* change_disk_state uses disk_state_from_md(device); in case D_NEGOTIATING not
	   necessary, and falls back to a local state change */
	rv = stable_state_change(resource, change_disk_state(device,
				D_NEGOTIATING, CS_VERBOSE | CS_SERIALIZE, "attach", NULL));

	if (rv < SS_SUCCESS) {
		if (rv == SS_CW_FAILED_BY_PEER)
			drbd_adm_msg(adm_ctx, "%s",
				"Probably this node is marked as intentional diskless on a peer");
		retcode = rv;
		goto force_diskless_dec;
	}

	device->device_conf.intentional_diskless = false; /* just in case... */

	mod_timer(&device->request_timer, jiffies + HZ);

	if (resource->role[NOW] == R_PRIMARY
	&&  device->ldev->md.current_uuid != UUID_JUST_CREATED)
		device->ldev->md.current_uuid |= UUID_PRIMARY;
	else
		device->ldev->md.current_uuid &= ~UUID_PRIMARY;

	if (resource->role[NOW] == R_PRIMARY)
		drbd_al_enable_now(device);
	drbd_md_sync(device);

	kobject_uevent(&disk_to_dev(device->vdisk)->kobj, KOBJ_CHANGE);
	put_ldev(device);
	mutex_unlock(&resource->adm_mutex);

	/*
	 * Wait for UUID negotiation with connected peers to settle before
	 * reporting the outcome to the caller.  In the no-peers case
	 * disk_state_from_md() resolves D_NEGOTIATING immediately inside the
	 * state change, so wait_event returns without blocking.
	 *
	 * D_DETACHING is set by sanitize_state() when all connected peers
	 * return L_NEG_NO_RESULT (stale re-attach with diverged data).  It
	 * will transition to D_DISKLESS via go_diskless(), so wait for that
	 * transition too before reporting the error.
	 */
	wait_event(device->misc_wait,
		   (ds = device->disk_state[NOW]) != D_ATTACHING &&
		    ds != D_NEGOTIATING &&
		    ds != D_DETACHING);

	if (ds == D_DISKLESS || ds == D_FAILED) {
		drbd_adm_msg(adm_ctx,
			"attach negotiation ended in unexpected state %s",
			drbd_disk_str(ds));
		retcode = ds == D_FAILED ? ERR_IO_MD_DISK : ERR_DATA_NOT_CURRENT;
	}
	goto out_no_adm_mutex;

 force_diskless_dec:
	put_ldev(device);
 force_diskless:
	change_disk_state(device, D_DISKLESS, CS_HARD, "attach", NULL);
 fail:
	kfree(bitmap); /* free unpublished local; NULL after publication */
	/* A bitmap this attach did not publish belongs to a backing device
	 * whose drbd_ldev_destroy() has not run yet.
	 */
	if (published_bitmap)
		drbd_bm_free(device);
	mutex_unlock_cond(&resource->conf_update, &have_conf_update);
	drbd_backing_dev_free(device, nbc);
	mutex_unlock(&resource->adm_mutex);
 out_no_adm_mutex:
	adm_ctx->result = retcode;
	return 0;
}

static enum drbd_disk_state get_disk_state(struct drbd_device *device)
{
	struct drbd_resource *resource = device->resource;
	enum drbd_disk_state disk_state;

	read_lock_irq(&resource->state_rwlock);
	disk_state = device->disk_state[NOW];
	read_unlock_irq(&resource->state_rwlock);
	return disk_state;
}

static int adm_detach(struct drbd_device *device, bool force, bool intentional_diskless,
		      const char *tag, struct drbd_adm_ctx *ctx)
{
	const char *err_str = NULL;
	int ret, retcode;

	device->device_conf.intentional_diskless = intentional_diskless;
	if (force) {
		set_bit(FORCE_DETACH, &device->flags);
		change_disk_state(device, D_DETACHING, CS_HARD, tag, NULL);
		retcode = SS_SUCCESS;
		goto out;
	}

	/* so no-one is stuck in drbd_al_begin_io */
	ret = drbd_suspend_io_interruptible(device, READ_AND_WRITE);
	if (ret) {
		device->device_conf.intentional_diskless = false;
		retcode = ERR_INTR;
		goto out;
	}
	retcode = stable_state_change(device->resource,
		change_disk_state(device, D_DETACHING,
			CS_VERBOSE | CS_SERIALIZE, tag, &err_str));
	/*
	 * D_DETACHING will transition to DISKLESS.
	 * I did not use CS_WAIT_COMPLETE above since that would deadlock on a backing device that
	 * does not finish the I/O requests from writing to internal meta-data.  Instead, I
	 * explicitly flush the worker queue here to ensure w_after_state_change() is completed.
	 */
	drbd_flush_workqueue_interruptible(device);

	drbd_resume_io(device);
	ret = wait_event_interruptible(device->misc_wait,
			get_disk_state(device) != D_DETACHING);
	if (retcode >= SS_SUCCESS) {
		wait_event_interruptible(device->misc_wait, !test_bit(GOING_DISKLESS, &device->flags));

		device->al_writ_cnt = 0;
		device->bm_writ_cnt = 0;
		device->read_cnt = 0;
		device->writ_cnt = 0;
		clear_bit(AL_SUSPENDED, &device->flags);
	} else {
		device->device_conf.intentional_diskless = false;
	}
	if (retcode == SS_IS_DISKLESS)
		retcode = SS_NOTHING_TO_DO;
	if (ret)
		retcode = ERR_INTR;
out:
	if (err_str) {
		drbd_adm_msg(ctx, "%s", err_str);
		kfree(err_str);
	} else if (retcode == SS_NO_UP_TO_DATE_DISK)
		put_device_opener_info(device, ctx);
	return retcode;
}

/* Detaching the disk is a process in multiple stages.  First we need to lock
 * out application IO, in-flight IO, IO stuck in drbd_al_begin_io.
 * Then we transition to D_DISKLESS, and wait for put_ldev() to return all
 * internal references as well.
 * Only then we have finally detached. */
int drbd_adm_detach(struct drbd_adm_ctx *adm_ctx)
{
	enum drbd_ret_code retcode = NO_ERROR;
	struct drbd_detach_parms parms = { };
	int err;

	if (adm_ctx->d->has_set(adm_ctx, DRBD_NL_SET_DETACH_PARMS)) {
		err = drbd_adm_overlay_detach_parms(adm_ctx, &parms);
		if (err) {
			retcode = ERR_MANDATORY_TAG;
			drbd_adm_msg_overlay_error(adm_ctx, err);
			goto out;
		}
	}

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}
	retcode = (enum drbd_ret_code)adm_detach(adm_ctx->device, parms.force_detach,
			parms.intentional_diskless_detach, "detach", adm_ctx);
	mutex_unlock(&adm_ctx->resource->adm_mutex);

out:
	adm_ctx->result = retcode;
	return 0;
}

static bool conn_resync_running(struct drbd_connection *connection)
{
	struct drbd_peer_device *peer_device;
	bool rv = false;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		if (peer_device->repl_state[NOW] == L_SYNC_SOURCE ||
		    peer_device->repl_state[NOW] == L_SYNC_TARGET ||
		    peer_device->repl_state[NOW] == L_PAUSED_SYNC_S ||
		    peer_device->repl_state[NOW] == L_PAUSED_SYNC_T) {
			rv = true;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

static bool conn_ov_running(struct drbd_connection *connection)
{
	struct drbd_peer_device *peer_device;
	bool rv = false;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr) {
		if (peer_device->repl_state[NOW] == L_VERIFY_S ||
		    peer_device->repl_state[NOW] == L_VERIFY_T) {
			rv = true;
			break;
		}
	}
	rcu_read_unlock();

	return rv;
}

static enum drbd_ret_code
_check_net_options(struct drbd_connection *connection, struct drbd_net_conf *old_net_conf,
		   struct drbd_net_conf *new_net_conf)
{
	if (new_net_conf->wire_protocol < DRBD_PROT_A ||
	    new_net_conf->wire_protocol > DRBD_PROT_C)
		return ERR_INVALID_REQUEST;

	if (old_net_conf && connection->cstate[NOW] == C_CONNECTED && connection->agreed_pro_version < 100) {
		if (new_net_conf->wire_protocol != old_net_conf->wire_protocol)
			return ERR_NEED_APV_100;

		if (new_net_conf->two_primaries != old_net_conf->two_primaries)
			return ERR_NEED_APV_100;

		if (strcmp(new_net_conf->integrity_alg, old_net_conf->integrity_alg))
			return ERR_NEED_APV_100;
	}

	if (!new_net_conf->two_primaries &&
	    connection->resource->role[NOW] == R_PRIMARY &&
	    connection->peer_role[NOW] == R_PRIMARY)
		return ERR_NEED_ALLOW_TWO_PRI;

	if (new_net_conf->two_primaries &&
	    (new_net_conf->wire_protocol != DRBD_PROT_C))
		return ERR_NOT_PROTO_C;

	if (new_net_conf->wire_protocol == DRBD_PROT_A &&
	    new_net_conf->fencing_policy == FP_STONITH)
		return ERR_STONITH_AND_PROT_A;

	if (new_net_conf->on_congestion != OC_BLOCK &&
	    new_net_conf->wire_protocol != DRBD_PROT_A)
		return ERR_CONG_NOT_PROTO_A;

	return NO_ERROR;
}

static enum drbd_ret_code
check_net_options(struct drbd_connection *connection, struct drbd_net_conf *new_net_conf)
{
	enum drbd_ret_code rv;

	rcu_read_lock();
	rv = _check_net_options(connection, rcu_dereference(connection->transport.net_conf), new_net_conf);
	rcu_read_unlock();

	return rv;
}

struct crypto {
	struct crypto_shash *verify_tfm;
	struct crypto_shash *csums_tfm;
	struct crypto_shash *cram_hmac_tfm;
	struct crypto_shash *integrity_tfm;
};

/**
 * alloc_digest() - Allocate an unkeyed hash from the configuration
 * @connection: Connection the hash is for
 * @tfm: Destination crypto_shash
 * @name: Which algorithm to use
 * @option: The configuration option the algorithm is set with
 * @ctx: for sending detailed error description to user-space
 */
static int
alloc_digest(struct drbd_connection *connection, struct crypto_shash **tfm,
	     const char *name, const char *option, struct drbd_adm_ctx *ctx)
{
	if (!name[0])
		return 0;

	*tfm = drbd_alloc_digest(connection, name, option, false);
	if (IS_ERR(*tfm)) {
		if (PTR_ERR(*tfm) == -ENOKEY)
			drbd_adm_msg(ctx,
				     "may not use %s for %s. It requires an unkeyed algorithm\n",
				     name, option);
		else
			drbd_adm_msg(ctx, "failed to allocate %s for %s\n", name, option);
		*tfm = NULL;
		return -EINVAL;
	}

	return 0;
}

static enum drbd_ret_code
alloc_crypto(struct drbd_connection *connection, struct crypto *crypto,
	     struct drbd_net_conf *new_net_conf, struct drbd_adm_ctx *ctx)
{
	char hmac_name[CRYPTO_MAX_ALG_NAME];
	int digest_size = 0;
	int err;

	err = alloc_digest(connection, &crypto->csums_tfm, new_net_conf->csums_alg,
			   "csums-alg", ctx);
	if (err)
		return ERR_CSUMS_ALG;

	err = alloc_digest(connection, &crypto->verify_tfm, new_net_conf->verify_alg,
			   "verify-alg", ctx);
	if (err)
		return ERR_VERIFY_ALG;

	err = alloc_digest(connection, &crypto->integrity_tfm, new_net_conf->integrity_alg,
			   "data-integrity-alg", ctx);
	if (err)
		return ERR_INTEGRITY_ALG;

	if (crypto->integrity_tfm) {
		const int max_digest_size = sizeof(((struct drbd_connection *)0)->scratch_buffer.d.before);

		digest_size = crypto_shash_digestsize(crypto->integrity_tfm);
		if (digest_size > max_digest_size) {
			drbd_adm_msg(ctx,
				"we currently support only digest sizes <= %d bits, but digest size of %s is %d bits\n",
				max_digest_size * 8, new_net_conf->integrity_alg, digest_size * 8);
			return ERR_INTEGRITY_ALG;
		}
	}

	if (new_net_conf->cram_hmac_alg[0] != 0) {
		snprintf(hmac_name, CRYPTO_MAX_ALG_NAME, "hmac(%s)",
			 new_net_conf->cram_hmac_alg);

		crypto->cram_hmac_tfm = crypto_alloc_shash(hmac_name, 0, 0);
		if (IS_ERR(crypto->cram_hmac_tfm)) {
			drbd_adm_msg(ctx, "failed to allocate %s for %s\n", hmac_name, "hmac");
			crypto->cram_hmac_tfm = NULL;
			return ERR_AUTH_ALG;
		}
	}

	return NO_ERROR;
}

static void free_crypto(struct crypto *crypto)
{
	crypto_free_shash(crypto->cram_hmac_tfm);
	crypto_free_shash(crypto->integrity_tfm);
	crypto_free_shash(crypto->csums_tfm);
	crypto_free_shash(crypto->verify_tfm);
}

int drbd_adm_net_opts(struct drbd_adm_ctx *adm_ctx)
{
	enum drbd_ret_code retcode = NO_ERROR;
	struct drbd_connection *connection;
	struct drbd_peer_device *peer_device;
	struct drbd_transport *transport;
	struct drbd_net_conf *old_net_conf, *new_net_conf = NULL;
	int err, vnr;
	int ovr; /* online verify running */
	int rsr; /* re-sync running */
	struct crypto crypto = { };

	connection = adm_ctx->connection;
	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}

	new_net_conf = kzalloc_obj(struct drbd_net_conf);
	if (!new_net_conf) {
		retcode = ERR_NOMEM;
		goto out;
	}

	drbd_flush_workqueue(&connection->sender_work);

	mutex_lock(&connection->resource->conf_update);
	mutex_lock(&connection->mutex[DATA_STREAM]);
	transport = &connection->transport;
	old_net_conf =
		rcu_dereference_protected(transport->net_conf,
					  lockdep_is_held(&connection->resource->conf_update));

	if (!old_net_conf) {
		drbd_adm_msg(adm_ctx, "%s", "net conf missing, try connect");
		retcode = ERR_INVALID_REQUEST;
		goto fail;
	}

	*new_net_conf = *old_net_conf;
	if (adm_ctx->set_defaults)
		drbd_set_net_conf_defaults(new_net_conf);

	/* The transport_name is immutable taking precedence over drbd_set_net_conf_defaults() */
	memcpy(new_net_conf->transport_name, old_net_conf->transport_name,
	       sizeof(new_net_conf->transport_name));
	new_net_conf->transport_name_len = old_net_conf->transport_name_len;
	new_net_conf->load_balance_paths = old_net_conf->load_balance_paths;

	err = drbd_adm_overlay_net_conf(adm_ctx, new_net_conf);
	if (err && err != -ENOMSG) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto fail;
	}

	if (adm_ctx->d->attr_present(adm_ctx, DRBD_ADM_F_NET_TRANSPORT_NAME) ||
	    adm_ctx->d->attr_present(adm_ctx, DRBD_ADM_F_NET_LOAD_BALANCE_PATHS)) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg(adm_ctx, "%s", "cannot change invariant setting");
		goto fail;
	}

	retcode = check_net_options(connection, new_net_conf);
	if (retcode != NO_ERROR)
		goto fail;

	/* re-sync running */
	rsr = conn_resync_running(connection);
	if (rsr && strcmp(new_net_conf->csums_alg, old_net_conf->csums_alg)) {
		retcode = ERR_CSUMS_RESYNC_RUNNING;
		goto fail;
	}

	/* online verify running */
	ovr = conn_ov_running(connection);
	if (ovr && strcmp(new_net_conf->verify_alg, old_net_conf->verify_alg)) {
		retcode = ERR_VERIFY_RUNNING;
		goto fail;
	}

	retcode = alloc_crypto(connection, &crypto, new_net_conf, adm_ctx);
	if (retcode != NO_ERROR)
		goto fail;

	/* Call before updating net_conf in case the transport needs to compare
	 * old and new configurations. */
	err = transport->class->ops.net_conf_change(transport, new_net_conf);
	if (err) {
		drbd_adm_msg(adm_ctx, "transport net_conf_change failed: %d", err);
		retcode = ERR_INVALID_REQUEST;
		goto fail;
	}

	rcu_assign_pointer(transport->net_conf, new_net_conf);
	connection->fencing_policy = new_net_conf->fencing_policy;

	/* max-buffers may have changed: let the hint be logged again */
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr)
		clear_bit(RS_MXB_LIMITED_LOGGED, peer_device->flags);

	if (!rsr) {
		crypto_free_shash(connection->csums_tfm);
		connection->csums_tfm = crypto.csums_tfm;
		crypto.csums_tfm = NULL;
	}
	if (!ovr) {
		crypto_free_shash(connection->verify_tfm);
		connection->verify_tfm = crypto.verify_tfm;
		crypto.verify_tfm = NULL;
	}

	crypto_free_shash(connection->integrity_tfm);
	connection->integrity_tfm = crypto.integrity_tfm;
	if (connection->cstate[NOW] >= C_CONNECTED && connection->agreed_pro_version >= 100)
		/* Do this without trying to take connection->data.mutex again.  */
		__drbd_send_protocol(connection, P_PROTOCOL_UPDATE);

	crypto_free_shash(connection->cram_hmac_tfm);
	connection->cram_hmac_tfm = crypto.cram_hmac_tfm;

	mutex_unlock(&connection->mutex[DATA_STREAM]);
	mutex_unlock(&connection->resource->conf_update);
	kvfree_rcu_mightsleep(old_net_conf);

	if (connection->cstate[NOW] >= C_CONNECTED) {
		struct drbd_peer_device *peer_device;
		int vnr;

		idr_for_each_entry(&connection->peer_devices, peer_device, vnr)
			send_sync_param_record_verify_alg(peer_device);
	}

	goto out;

 fail:
	mutex_unlock(&connection->mutex[DATA_STREAM]);
	mutex_unlock(&connection->resource->conf_update);
	free_crypto(&crypto);
	kfree(new_net_conf);
 out:
	mutex_unlock(&adm_ctx->resource->adm_mutex);
 out_no_adm_mutex:
	adm_ctx->result = retcode;
	return 0;
}

static int adjust_resync_fifo(struct drbd_peer_device *peer_device,
			      struct drbd_peer_device_conf *conf,
			      struct fifo_buffer **pp_old_plan)
{
	struct fifo_buffer *old_plan, *new_plan = NULL;
	unsigned int fifo_size;

	fifo_size = (conf->c_plan_ahead * 10 * RS_MAKE_REQS_INTV) / HZ;

	old_plan = rcu_dereference_protected(peer_device->rs_plan_s,
			     lockdep_is_held(&peer_device->connection->resource->conf_update));
	if (!old_plan || fifo_size != old_plan->size) {
		new_plan = fifo_alloc(fifo_size);
		if (!new_plan) {
			drbd_err(peer_device, "kmalloc of fifo_buffer failed");
			return -ENOMEM;
		}
		rcu_assign_pointer(peer_device->rs_plan_s, new_plan);
		if (pp_old_plan)
			*pp_old_plan = old_plan;
	}

	return 0;
}

int drbd_adm_peer_device_opts(struct drbd_adm_ctx *adm_ctx)
{
	enum drbd_ret_code retcode = NO_ERROR;
	struct drbd_peer_device *peer_device;
	struct drbd_peer_device_conf *old_peer_device_conf, *new_peer_device_conf = NULL;
	struct fifo_buffer *old_plan = NULL;
	struct drbd_device *device;
	bool notify = false;
	int err;

	peer_device = adm_ctx->peer_device;
	device = peer_device->device;

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}
	mutex_lock(&adm_ctx->resource->conf_update);

	new_peer_device_conf = kzalloc_obj(struct drbd_peer_device_conf);
	if (!new_peer_device_conf)
		goto fail;

	old_peer_device_conf =
		rcu_dereference_protected(peer_device->conf,
					  lockdep_is_held(&adm_ctx->resource->conf_update));
	*new_peer_device_conf = *old_peer_device_conf;
	if (adm_ctx->set_defaults)
		drbd_set_peer_device_conf_defaults(new_peer_device_conf);

	err = drbd_adm_overlay_peer_device_conf(adm_ctx, new_peer_device_conf);
	if (err && err != -ENOMSG) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto fail_ret_set;
	}

	if (!old_peer_device_conf->bitmap && new_peer_device_conf->bitmap &&
	    peer_device->bitmap_index == -1) {
		if (get_ldev(device)) {
			err = allocate_bitmap_index(peer_device, device->ldev);
			put_ldev(device);
			if (err) {
				drbd_adm_msg(adm_ctx, "%s",
					     "No bitmap slot available in meta-data");
				retcode = ERR_INVALID_REQUEST;
				goto fail_ret_set;
			}
			drbd_info(peer_device,
				  "Former intentional diskless peer got bitmap slot %d\n",
				  peer_device->bitmap_index);
			drbd_md_sync(device);
			notify = true;
		}
	}

	if (old_peer_device_conf->bitmap && !new_peer_device_conf->bitmap) {
		enum drbd_disk_state pdsk = peer_device->disk_state[NOW];
		enum drbd_disk_state disk = device->disk_state[NOW];

		if (!(disk == D_DISKLESS || pdsk == D_DISKLESS || pdsk == D_UNKNOWN)) {
			drbd_adm_msg(adm_ctx, "%s",
				     "Can not drop the bitmap when both sides have a disk");
			retcode = ERR_INVALID_REQUEST;
			goto fail_ret_set;
		}
		err = clear_peer_slot(device, peer_device->node_id, MDF_NODE_EXISTS);
		if (!err) {
			peer_device->bitmap_index = -1;
			notify = true;
		}
	}

	if (!expect(peer_device, new_peer_device_conf->resync_rate >= 1))
		new_peer_device_conf->resync_rate = 1;

	if (new_peer_device_conf->c_plan_ahead > DRBD_C_PLAN_AHEAD_MAX)
		new_peer_device_conf->c_plan_ahead = DRBD_C_PLAN_AHEAD_MAX;

	/* c-plan-ahead 0 selects the fixed resync-rate, which the sender paces
	 * against c-max-rate as well. Say so, but leave the configured value
	 * alone: clamping it here would make every later "drbdadm adjust" see a
	 * setting that differs from the configuration file and set it again.
	 */
	if (new_peer_device_conf->c_plan_ahead == 0 &&
	    new_peer_device_conf->c_max_rate &&
	    new_peer_device_conf->c_max_rate < new_peer_device_conf->resync_rate)
		drbd_adm_msg(adm_ctx,
			     "c-plan-ahead 0: resync-rate %u KiB/s is above c-max-rate %u KiB/s, the resync will run at c-max-rate",
			     new_peer_device_conf->resync_rate,
			     new_peer_device_conf->c_max_rate);

	err = adjust_resync_fifo(peer_device, new_peer_device_conf, &old_plan);
	if (err)
		goto fail;

	rcu_assign_pointer(peer_device->conf, new_peer_device_conf);

	kvfree_rcu_mightsleep(old_peer_device_conf);
	kfree(old_plan);

	/* No need to call drbd_send_sync_param() here. The values in
	 * peer_device->conf that we send are ignored by recent peers anyway. */

	if (0) {
fail:
		retcode = ERR_NOMEM;
fail_ret_set:
		kfree(new_peer_device_conf);
	}

	mutex_unlock(&adm_ctx->resource->conf_update);
	mutex_unlock(&adm_ctx->resource->adm_mutex);
out_no_adm_mutex:
	if (notify)
		drbd_broadcast_peer_device_state(peer_device);
	adm_ctx->result = retcode;
	return 0;

}

int drbd_create_peer_device_default_config(struct drbd_peer_device *peer_device)
{
	struct drbd_peer_device_conf *conf;
	int err;

	conf = kzalloc_obj(*conf);
	if (!conf)
		return -ENOMEM;

	drbd_set_peer_device_conf_defaults(conf);
	err = adjust_resync_fifo(peer_device, conf, NULL);
	if (err) {
		kfree(conf);
		return err;
	}

	RCU_INIT_POINTER(peer_device->conf, conf);

	return 0;
}

static void connection_to_info(struct drbd_connection_info *info,
			       struct drbd_connection *connection)
{
	info->conn_connection_state = connection->cstate[NOW];
	info->conn_role = connection->peer_role[NOW];
#ifdef CONFIG_DRBD_COMPAT_84
	/* No "before" state of its own; see resource_to_info() above. */
	info->old_conn_connection_state = info->conn_connection_state;
	info->old_conn_role = info->conn_role;
#endif
}

#define str_to_info(info, field, str) ({ \
	strscpy(info->field, str, sizeof(info->field)); \
	info->field ## _len = min(strlen(str), sizeof(info->field)); \
})

/* shared logic between peer_device_to_info and peer_device_state_change_to_info */
static void __peer_device_to_info(struct drbd_peer_device_info *info,
				  struct drbd_peer_device *peer_device,
				  enum which_state which)
{
	info->peer_resync_susp_dependency = resync_susp_comb_dep(peer_device, which);
	info->peer_is_intentional_diskless = !want_bitmap(peer_device);
}

static void peer_device_to_info(struct drbd_peer_device_info *info,
				struct drbd_peer_device *peer_device)
{
	info->peer_repl_state = peer_device->repl_state[NOW];
	info->peer_disk_state = peer_device->disk_state[NOW];
	info->peer_resync_susp_user = peer_device->resync_susp_user[NOW];
	info->peer_resync_susp_peer = peer_device->resync_susp_peer[NOW];
	info->peer_resync_susp_max_parallel = peer_device->resync_susp_max_parallel[NOW];
	__peer_device_to_info(info, peer_device, NOW);
#ifdef CONFIG_DRBD_COMPAT_84
	/*
	 * No "before" state of its own; see resource_to_info() above. This
	 * matters in particular for drbd_broadcast_peer_device_state()'s
	 * RS_PROGRESS-driven NOTIFY_CHANGE call (drbd_nl.c): it fires far
	 * more often than the resync bitmap-writeout path's own throttled
	 * SIB_SYNC_PROGRESS emission, and without old == new here it would
	 * feed compat84_notify_peer_device_state()'s fused-event code a
	 * fabricated repl/disk-state transition from uninitialized stack
	 * data instead of correctly reporting no change.
	 */
	info->old_peer_repl_state = info->peer_repl_state;
	info->old_peer_disk_state = info->peer_disk_state;
	info->old_peer_resync_susp_user = info->peer_resync_susp_user;
	info->old_peer_resync_susp_peer = info->peer_resync_susp_peer;
	info->old_peer_resync_susp_dependency = info->peer_resync_susp_dependency;
#endif
}

void peer_device_state_change_to_info(struct drbd_peer_device_info *info,
				      struct drbd_peer_device_state_change *state_change)
{
	info->peer_repl_state = state_change->repl_state[NEW];
	info->peer_disk_state = state_change->disk_state[NEW];
	info->peer_resync_susp_user = state_change->resync_susp_user[NEW];
	info->peer_resync_susp_peer = state_change->resync_susp_peer[NEW];
	info->peer_resync_susp_max_parallel = state_change->resync_susp_max_parallel[NEW];
	__peer_device_to_info(info, state_change->peer_device, NEW);
#ifdef CONFIG_DRBD_COMPAT_84
	info->old_peer_repl_state = state_change->repl_state[OLD];
	info->old_peer_disk_state = state_change->disk_state[OLD];
	/*
	 * Exact pre-transition values, straight from the frozen snapshot
	 * (unlike the live peer_device object, where which_state's OLD
	 * aliases NOW and would already read the post-transition value by
	 * the time a notification runs). old_peer_resync_susp_dependency
	 * combines resync_susp_dependency[OLD] and resync_susp_other_c[OLD],
	 * but not resync_susp_comb_dep()'s third term (sync source with an
	 * inconsistent local disk): that needs the sibling device's
	 * disk_state[OLD], which this callback cannot reach. The v1 dialect
	 * allows a single peer only, and with one peer that term is always
	 * false, so the result equals resync_susp_comb_dep().
	 */
	info->old_peer_resync_susp_user = state_change->resync_susp_user[OLD];
	info->old_peer_resync_susp_peer = state_change->resync_susp_peer[OLD];
	info->old_peer_resync_susp_dependency =
		state_change->resync_susp_dependency[OLD] || state_change->resync_susp_other_c[OLD];
#endif
}

/* shared logic between device_to_info and device_state_change_to_info */
static void __device_to_info(struct drbd_device_info *info,
			     struct drbd_device *device)
{
	info->is_intentional_diskless = device->device_conf.intentional_diskless;
	info->dev_is_open = device->open_cnt != 0;

	rcu_read_lock();
	if (get_ldev_if_state(device, D_FAILED)) {
		struct drbd_disk_conf *disk_conf =
			rcu_dereference(device->ldev->disk_conf);
		str_to_info(info, backing_dev_path, disk_conf->backing_dev);
		put_ldev(device);
	} else {
		info->backing_dev_path[0] = '\0';
		info->backing_dev_path_len = 0;
	}
	rcu_read_unlock();
}

void device_to_info(struct drbd_device_info *info,
			   struct drbd_device *device)
{
	info->dev_disk_state = device->disk_state[NOW];
	info->dev_has_quorum = device->have_quorum[NOW];
	__device_to_info(info, device);
#ifdef CONFIG_DRBD_COMPAT_84
	/* No "before" state of its own; see resource_to_info() above. */
	info->old_dev_disk_state = info->dev_disk_state;
#endif
}

void device_state_change_to_info(struct drbd_device_info *info,
				 struct drbd_device_state_change *state_change)
{
	info->dev_disk_state = state_change->disk_state[NEW];
	info->dev_has_quorum = state_change->have_quorum[NEW];
	__device_to_info(info, state_change->device);
#ifdef CONFIG_DRBD_COMPAT_84
	info->old_dev_disk_state = state_change->disk_state[OLD];
#endif
}

static bool is_resync_target_in_other_connection(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_peer_device *p;

	for_each_peer_device(p, device) {
		if (p == peer_device)
			continue;

		if (p->repl_state[NOW] == L_SYNC_TARGET)
			return true;
	}

	return false;
}

static enum drbd_ret_code drbd_check_name_str(const char *name, const bool strict);
static void drbd_msg_put_name_error(struct drbd_adm_ctx *ctx, enum drbd_ret_code ret_code);

static enum drbd_ret_code drbd_check_conn_name(struct drbd_resource *resource, const char *new_name)
{
	struct drbd_connection *connection;
	enum drbd_ret_code retcode = NO_ERROR;
	struct drbd_net_conf *nc;
	const char *tmp_name;

	retcode = drbd_check_name_str(new_name, drbd_strict_names);
	if (retcode != NO_ERROR)
		return retcode;
	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		/* is this even possible? */
		nc = rcu_dereference(connection->transport.net_conf);
		if (!nc)
			continue;
		tmp_name = nc->name;
		if (!tmp_name)
			continue;
		if (strcmp(tmp_name, new_name))
			continue;
		retcode = ERR_ALREADY_EXISTS;
		break;
	}
	rcu_read_unlock();
	return retcode;
}

static int adm_new_connection(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_connection_info connection_info;
	enum drbd_notification_type flags;
	unsigned int peer_devices = 0;
	struct drbd_device *device;
	struct drbd_peer_device *peer_device;
	struct drbd_net_conf *old_net_conf, *new_net_conf = NULL;
	struct crypto crypto = { NULL, };
	struct drbd_connection *connection;
	enum drbd_ret_code retcode = NO_ERROR;
	int i, err;
	char *transport_name;
	struct drbd_transport_class *tr_class;
	struct drbd_transport *transport;
	struct drbd_connection *connection2;
	int pre_110_node_id = -1, pre_110_pro = 0;

	/* allocation not in the IO path, drbdsetup / netlink process context */
	new_net_conf = kzalloc_obj(*new_net_conf);
	if (!new_net_conf)
		return ERR_NOMEM;

	drbd_set_net_conf_defaults(new_net_conf);

	err = drbd_adm_overlay_net_conf(adm_ctx, new_net_conf);
	if (err) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto fail;
	}

	retcode = drbd_check_conn_name(adm_ctx->resource, new_net_conf->name);
	if (retcode != NO_ERROR) {
		drbd_msg_put_name_error(adm_ctx, retcode);
		goto fail;
	}

	transport_name = new_net_conf->transport_name_len ? new_net_conf->transport_name :
		new_net_conf->load_balance_paths ? "lb-tcp" : "tcp";
	tr_class = drbd_get_transport_class(transport_name);
	if (!tr_class) {
		retcode = ERR_CREATE_TRANSPORT;
		goto fail;
	}

	connection = drbd_create_connection(adm_ctx->resource, tr_class);
	if (!connection) {
		retcode = ERR_NOMEM;
		goto fail_put_transport;
	}
	connection->peer_node_id = adm_ctx->peer_node_id;
	/* transport class reference now owned by connection,
	 * prevent double cleanup. */
	tr_class = NULL;

	mutex_lock(&adm_ctx->resource->conf_update);
	retcode = check_net_options(connection, new_net_conf);
	if (retcode != NO_ERROR)
		goto unlock_fail_free_connection;

	retcode = alloc_crypto(connection, &crypto, new_net_conf, adm_ctx);
	if (retcode != NO_ERROR)
		goto unlock_fail_free_connection;

	((char *)new_net_conf->shared_secret)[SHARED_SECRET_MAX-1] = 0;

	idr_for_each_entry(&adm_ctx->resource->devices, device, i) {
		int id;

		retcode = ERR_NOMEM;
		peer_device = create_peer_device(device, connection);
		if (!peer_device)
			goto unlock_fail_free_connection;
		id = idr_alloc(&connection->peer_devices, peer_device,
			       device->vnr, device->vnr + 1, GFP_KERNEL);
		if (id < 0)
			goto unlock_fail_free_connection;

		if (get_ldev(device)) {
			/*
			 * Until the first connect of an 8.4 resource has set
			 * the node ids, the 8.4 peer slot is not yet
			 * md.peers[peer_node_id].
			 */
			struct drbd_peer_md *peer_md =
				test_bit(LEGACY_84_MD, &device->flags) &&
				adm_ctx->resource->res_opts.node_id == -1 ?
				drbd_md_peer_84(&device->ldev->md) :
				&device->ldev->md.peers[adm_ctx->peer_node_id];

			if (test_bit(__MDF_PEER_OUTDATED, &peer_md->flags))
				peer_device->disk_state[NOW] = D_OUTDATED;
			if (test_bit(DEGR_WFC_T_84, &device->flags))
				set_bit(USE_DEGR_WFC_T, peer_device->flags);
			put_ldev(device);
		}
	}

	/* Set bitmap_index if it was allocated previously */
	idr_for_each_entry(&connection->peer_devices, peer_device, i) {
		unsigned int bitmap_index;

		device = peer_device->device;
		if (!get_ldev(device))
			continue;

		bitmap_index = device->ldev->md.peers[adm_ctx->peer_node_id].bitmap_index;
		if (bitmap_index != -1) {
			if (want_bitmap(peer_device))
				peer_device->bitmap_index = bitmap_index;
			else
				clear_bit(__MDF_HAVE_BITMAP,
					  &device->ldev->md.peers[adm_ctx->peer_node_id].flags);
		}
		put_ldev(device);
	}

	idr_for_each_entry(&connection->peer_devices, peer_device, i) {
		peer_device->send_cnt = 0;
		peer_device->recv_cnt = 0;
	}

	idr_for_each_entry(&connection->peer_devices, peer_device, i) {
		struct drbd_device *device = peer_device->device;

		peer_device->resync_susp_other_c[NOW] =
			is_resync_target_in_other_connection(peer_device);
		list_add_rcu(&peer_device->peer_devices, &device->peer_devices);
		kref_get(&connection->kref);
		kref_debug_get(&connection->kref_debug, 3);
		kref_get(&device->kref);
		kref_debug_get(&device->kref_debug, 1);
		peer_devices++;
		peer_device->node_id = connection->peer_node_id;
	}

	write_lock_irq(&adm_ctx->resource->state_rwlock);

	/*
	 * Initialize to the current dagtag so that flushes can be acked even
	 * if no further writes occur.
	 */
	connection->last_peer_ack_dagtag_seen = READ_ONCE(adm_ctx->resource->dagtag_sector);

	/* A peer below protocol 110 must stay the only one (drbd_do_features()) */
	for_each_connection(connection2, adm_ctx->resource) {
		if (test_bit(CONN_PRE_110, &connection2->flags)) {
			pre_110_node_id = connection2->peer_node_id;
			pre_110_pro = connection2->agreed_pro_version;
			break;
		}
	}
	if (pre_110_node_id >= 0) {
		write_unlock_irq(&adm_ctx->resource->state_rwlock);
		drbd_adm_msg(adm_ctx,
			     "peer %d is connected with protocol %d, which allows no other connection",
			     pre_110_node_id, pre_110_pro);
		retcode = ERR_INVALID_REQUEST;
		goto unlock_fail_free_connection;
	}

	list_add_tail_rcu(&connection->connections, &adm_ctx->resource->connections);
	write_unlock_irq(&adm_ctx->resource->state_rwlock);

	transport = &connection->transport;
	old_net_conf = rcu_dereference_protected(transport->net_conf,
						 lockdep_is_held(&adm_ctx->resource->conf_update));
	if (old_net_conf) {
		retcode = ERR_NET_CONFIGURED;
		goto unlock_fail_free_connection;
	}

	err = transport->class->ops.net_conf_change(transport, new_net_conf);
	if (err) {
		drbd_adm_msg(adm_ctx, "transport net_conf_change failed: %d", err);
		retcode = ERR_INVALID_REQUEST;
		goto unlock_fail_free_connection;
	}

	rcu_assign_pointer(transport->net_conf, new_net_conf);
	connection->fencing_policy = new_net_conf->fencing_policy;

	connection->cram_hmac_tfm = crypto.cram_hmac_tfm;
	connection->integrity_tfm = crypto.integrity_tfm;
	connection->csums_tfm = crypto.csums_tfm;
	connection->verify_tfm = crypto.verify_tfm;

	/* transferred ownership. prevent double cleanup. */
	new_net_conf = NULL;
	memset(&crypto, 0, sizeof(crypto));

	if (connection->peer_node_id > adm_ctx->resource->max_node_id)
		adm_ctx->resource->max_node_id = connection->peer_node_id;

	connection_to_info(&connection_info, connection);
	flags = (peer_devices--) ? NOTIFY_CONTINUES : 0;
	mutex_lock(&notification_mutex);
	notify_connection_state(NULL, 0, connection, &connection_info, NOTIFY_CREATE | flags);
	idr_for_each_entry(&connection->peer_devices, peer_device, i) {
		struct drbd_peer_device_info peer_device_info;

		peer_device_to_info(&peer_device_info, peer_device);
		flags = (peer_devices--) ? NOTIFY_CONTINUES : 0;
		notify_peer_device_state(NULL, 0, peer_device, &peer_device_info, NOTIFY_CREATE | flags);
	}
	mutex_unlock(&notification_mutex);

	mutex_unlock(&adm_ctx->resource->conf_update);

	drbd_debugfs_connection_add(connection); /* after ->net_conf was assigned */
	drbd_thread_start(&connection->sender);
	return NO_ERROR;

unlock_fail_free_connection:
	drbd_unregister_connection(connection);
	mutex_unlock(&adm_ctx->resource->conf_update);
	synchronize_rcu();
	drbd_reclaim_connection(&connection->rcu);
fail_put_transport:
	drbd_put_transport_class(tr_class);
fail:
	free_crypto(&crypto);
	kfree(new_net_conf);

	return retcode;
}

static bool path_my_addr_eq(const struct drbd_path *path, const struct drbd_path_parms *pp)
{
	return path->my_addr_len == pp->my_addr_len &&
		memcmp(&path->my_addr, pp->my_addr, pp->my_addr_len) == 0;
}

static bool path_peer_addr_eq(const struct drbd_path *path, const struct drbd_path_parms *pp)
{
	return path->peer_addr_len == pp->peer_addr_len &&
		memcmp(&path->peer_addr, pp->peer_addr, pp->peer_addr_len) == 0;
}

static enum drbd_ret_code
check_path_against_parms(const struct drbd_path *path, const struct drbd_path_parms *pp)
{
	enum drbd_ret_code ret = NO_ERROR;

	if (path_my_addr_eq(path, pp))
		ret = ERR_LOCAL_ADDR;
	if (path_peer_addr_eq(path, pp))
		ret = (ret == ERR_LOCAL_ADDR ? ERR_LOCAL_AND_PEER_ADDR : ERR_PEER_ADDR);
	return ret;
}

static enum drbd_ret_code
check_path_usable(struct drbd_adm_ctx *adm_ctx, const struct drbd_path_parms *pp)
{
	struct drbd_resource *resource;
	struct drbd_connection *connection;
	enum drbd_ret_code retcode = NO_ERROR;

	if (!(pp->my_addr_len && pp->peer_addr_len)) {
		drbd_adm_msg(adm_ctx, "%s", "connection endpoint(s) missing");
		return ERR_INVALID_REQUEST;
	}

	for_each_resource_rcu(resource, &drbd_resources) {
		for_each_connection_rcu(connection, resource) {
			struct drbd_path *path;

			list_for_each_entry_rcu(path, &connection->transport.paths, list) {
				retcode = check_path_against_parms(path, pp);
				if (retcode == NO_ERROR)
					continue;
				/* Within the same resource, it is ok to use
				 * the same endpoint several times */
				if (retcode != ERR_LOCAL_AND_PEER_ADDR &&
				    resource == adm_ctx->resource)
					continue;
				return retcode;
			}
		}
	}
	return NO_ERROR;
}

/* Check that adding the candidate path does not make incoming connections
 * ambiguous between paths of distinct connections of the resource. Same-
 * connection ambiguity is harmless because the assignment is irrelevant.
 */
static enum drbd_ret_code
check_path_not_ambiguous(struct drbd_adm_ctx *adm_ctx,
			 struct drbd_path *candidate)
{
	struct drbd_resource *resource = adm_ctx->resource;
	struct drbd_connection *connection;

	for_each_connection_rcu(connection, resource) {
		struct drbd_transport *transport = &connection->transport;
		struct drbd_path *path;

		if (connection == adm_ctx->connection)
			continue;
		if (transport->class != candidate->transport->class)
			continue;

		list_for_each_entry_rcu(path, &transport->paths, list) {
			if (drbd_path_conflicts_by_listener(path, candidate)) {
				drbd_adm_msg(adm_ctx, "%s",
					"path indistinguishable from path in another connection");
				return ERR_PATH_COLLISION;
			}
		}
	}
	return NO_ERROR;
}


static enum drbd_ret_code
adm_add_path(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_transport *transport = &adm_ctx->connection->transport;
	struct drbd_resource *resource = adm_ctx->resource;
	struct drbd_connection *connection = adm_ctx->connection;
	struct drbd_path_parms pp = { };
	struct drbd_path *path;
	struct net *existing_net;
	enum drbd_ret_code retcode = NO_ERROR;
	int err;

	/* parse and validate only */
	existing_net = drbd_net_assigned_to_connection(adm_ctx->connection);
	if (existing_net && !net_eq(adm_ctx->net, existing_net)) {
		drbd_adm_msg(adm_ctx, "%s",
			     "connection already assigned to a different network namespace");
		return ERR_INVALID_REQUEST;
	}

	err = drbd_adm_overlay_path_parms(adm_ctx, &pp);
	if (err) {
		drbd_adm_msg_overlay_error(adm_ctx, err);
		return ERR_MANDATORY_TAG;
	}

	path = kzalloc(transport->class->path_instance_size, GFP_KERNEL);
	if (!path)
		return ERR_NOMEM;

	path->net = adm_ctx->net;
	path->my_addr_len = pp.my_addr_len;
	memcpy(&path->my_addr, pp.my_addr, path->my_addr_len);
	path->peer_addr_len = pp.peer_addr_len;
	memcpy(&path->peer_addr, pp.peer_addr, path->peer_addr_len);
	path->transport = transport;
	kref_init(&path->kref);
	kref_get(&adm_ctx->connection->kref);
	kref_debug_get(&adm_ctx->connection->kref_debug, 17);

	rcu_read_lock();
	retcode = check_path_usable(adm_ctx, &pp);
	if (retcode == NO_ERROR)
		retcode = check_path_not_ambiguous(adm_ctx, path);
	rcu_read_unlock();
	if (retcode != NO_ERROR) {
		kref_put(&path->kref, drbd_destroy_path);
		return retcode;
	}

	if (connection->resource->res_opts.drbd8_compat_mode && resource->res_opts.node_id == -1) {
		err = drbd_setup_node_ids_84(connection, path, adm_ctx->peer_node_id);
		if (err) {
			drbd_adm_msg(adm_ctx, "%s",
				err == -ENOTUNIQ ? "node-id from drbdsetup and meta-data differ" :
				"error setting up node IDs");
			kref_put(&path->kref, drbd_destroy_path);
			return ERR_INVALID_REQUEST;
		}
	}

	/* Exclusive with transport op "prepare_connect()" */
	mutex_lock(&resource->conf_update);

	err = transport->class->ops.add_path(path);

	if (err) {
		kref_put(&path->kref, drbd_destroy_path);
		drbd_err(connection, "add_path() failed with %d\n", err);
		drbd_adm_msg(adm_ctx, "%s", "add_path on transport failed");
		mutex_unlock(&resource->conf_update);
		return ERR_INVALID_REQUEST;
	}

	/* Exclusive with reading state, in particular remember_state_change() */
	write_lock_irq(&resource->state_rwlock);
	list_add_tail_rcu(&path->list, &transport->paths);
	write_unlock_irq(&resource->state_rwlock);

	mutex_unlock(&resource->conf_update);

	notify_path(adm_ctx->connection, path, NOTIFY_CREATE);
	return NO_ERROR;
}

int drbd_adm_connect(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_connect_parms parms = { 0, };
	struct drbd_peer_device *peer_device;
	struct drbd_connection *connection;
	enum drbd_ret_code retcode = NO_ERROR;
	enum drbd_state_rv rv;
	enum drbd_conn_state cstate;
	int i, err;

	connection = adm_ctx->connection;
	cstate = connection->cstate[NOW];
	if (cstate != C_STANDALONE) {
		retcode = ERR_NET_CONFIGURED;
		goto out;
	}

	if (first_path(connection) == NULL) {
		drbd_adm_msg(adm_ctx, "%s", "connection endpoint(s) missing");
		retcode = ERR_INVALID_REQUEST;
		goto out;
	}

	if (!net_eq(adm_ctx->net, drbd_net_assigned_to_connection(connection))) {
		drbd_adm_msg(adm_ctx, "%s", "connection assigned to a different network namespace");
		retcode = ERR_INVALID_REQUEST;
		goto out;
	}

	if (adm_ctx->d->has_set(adm_ctx, DRBD_NL_SET_CONNECT_PARMS)) {
		err = drbd_adm_overlay_connect_parms(adm_ctx, &parms);
		if (err) {
			retcode = ERR_MANDATORY_TAG;
			drbd_adm_msg_overlay_error(adm_ctx, err);
			goto out;
		}
	}
	if (parms.discard_my_data) {
		if (adm_ctx->resource->role[NOW] == R_PRIMARY) {
			retcode = ERR_DISCARD_IMPOSSIBLE;
			goto out;
		}
		set_bit(CONN_DISCARD_MY_DATA, &connection->flags);
	}
	if (parms.tentative) {
		set_bit(CONN_DRY_RUN, &connection->flags);
		set_bit(CONN_DRY_RUN_LOCAL, &connection->flags);
	}

	/* Eventually allocate bitmap indexes for the peer_devices here */
	idr_for_each_entry(&connection->peer_devices, peer_device, i) {
		struct drbd_device *device;

		if (peer_device->bitmap_index != -1 || !want_bitmap(peer_device))
			continue;

		device = peer_device->device;
		if (!get_ldev(device))
			continue;

		err = allocate_bitmap_index(peer_device, device->ldev);
		put_ldev(device);
		if (err) {
			retcode = ERR_INVALID_REQUEST;
			goto out;
		}
		drbd_md_mark_dirty(device);
	}

	rv = change_cstate_tag(connection, C_UNCONNECTED, CS_VERBOSE, "connect", NULL);
	adm_ctx->result = rv;
	return 0;
out:
	adm_ctx->result = retcode;
	return 0;
}

int drbd_adm_new_peer(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_connection *connection;
	struct drbd_resource *resource;
	enum drbd_ret_code retcode = NO_ERROR;
	struct drbd_device *device;
	int vnr, n_connections = 0;

	resource = adm_ctx->resource;
	if (mutex_lock_interruptible(&resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		bool fail = false;

		if (get_ldev_if_state(device, D_FAILED)) {
			fail = !device->ldev->disk_conf->d_bitmap;
			put_ldev(device);
		}
		if (fail) {
			rcu_read_unlock();
			retcode = ERR_INVALID_REQUEST;
			drbd_adm_msg(adm_ctx,
			      "Cannot add a peer while having a disk without an allocated bitmap");
			goto out_unlock;
		}
	}
	rcu_read_unlock();

	for_each_connection(connection, resource)
		n_connections++;
	if (resource->res_opts.drbd8_compat_mode && n_connections >= 1) {
		retcode = ERR_INVALID_REQUEST;
		drbd_adm_msg(adm_ctx, "drbd8 compat mode allows one peer at max");
		goto out_unlock;
	}

	/* ensure uniqueness of peer_node_id by checking with adm_mutex */
	connection = drbd_connection_by_node_id(resource, adm_ctx->peer_node_id);
	if (adm_ctx->connection || connection) {
		retcode = ERR_INVALID_REQUEST;
		drbd_adm_msg(adm_ctx,
			     "Connection for peer node id %d already exists",
			     adm_ctx->peer_node_id);
	} else {
		retcode = adm_new_connection(adm_ctx);
	}

out_unlock:
	mutex_unlock(&resource->adm_mutex);
out:
	adm_ctx->result = retcode;
	return 0;
}

int drbd_adm_new_path(struct drbd_adm_ctx *adm_ctx)
{
	enum drbd_ret_code retcode = NO_ERROR;

	/* remote transport endpoints need to be globally unique */
	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
	} else {
		retcode = adm_add_path(adm_ctx);
		mutex_unlock(&adm_ctx->resource->adm_mutex);
	}
	adm_ctx->result = retcode;
	return 0;
}

static enum drbd_ret_code
adm_del_path(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_resource *resource = adm_ctx->resource;
	struct drbd_connection *connection = adm_ctx->connection;
	struct drbd_transport *transport = &connection->transport;
	struct drbd_path_parms pp = { };
	struct drbd_path *path;
	int nr_paths = 0;
	int err;

	/* parse and validate only */
	if (!net_eq(adm_ctx->net, drbd_net_assigned_to_connection(connection))) {
		drbd_adm_msg(adm_ctx, "%s", "connection assigned to a different network namespace");
		return ERR_INVALID_REQUEST;
	}

	err = drbd_adm_overlay_path_parms(adm_ctx, &pp);
	if (err) {
		drbd_adm_msg_overlay_error(adm_ctx, err);
		return ERR_MANDATORY_TAG;
	}

	if (!(pp.my_addr_len && pp.peer_addr_len)) {
		drbd_adm_msg(adm_ctx, "%s", "connection endpoint(s) missing");
		return ERR_INVALID_REQUEST;
	}

	list_for_each_entry(path, &transport->paths, list)
		nr_paths++;

	if (nr_paths == 1 && connection->cstate[NOW] >= C_CONNECTING) {
		drbd_adm_msg(adm_ctx, "%s", "Can not delete last path, use disconnect first!");
		return ERR_INVALID_REQUEST;
	}

	err = -ENOENT;
	list_for_each_entry(path, &transport->paths, list) {
		if (!path_my_addr_eq(path, &pp))
			continue;
		if (!path_peer_addr_eq(path, &pp))
			continue;

		/* Exclusive with transport op "prepare_connect()" */
		mutex_lock(&resource->conf_update);

		if (!transport->class->ops.may_remove_path(path)) {
			err = -EBUSY;
			mutex_unlock(&resource->conf_update);
			break;
		}

		transport->class->ops.remove_path(path);

		set_bit(TR_UNREGISTERED, &path->flags);
		/* Ensure flag visible before list manipulation. */
		smp_wmb();

		/* Exclusive with reading state, in particular remember_state_change() */
		write_lock_irq(&resource->state_rwlock);
		list_del_rcu(&path->list);
		write_unlock_irq(&resource->state_rwlock);

		mutex_unlock(&resource->conf_update);

		notify_path(connection, path, NOTIFY_DESTROY);
		/* Transport modules might use RCU on the path list. */
		call_rcu(&path->rcu, drbd_reclaim_path);

		return NO_ERROR;
	}

	drbd_err(connection, "del_path() failed with %d\n", err);
	drbd_adm_msg(adm_ctx, "%s",
		     err == -ENOENT ? "no such path" : "del_path on transport failed");
	return ERR_INVALID_REQUEST;
}

int drbd_adm_del_path(struct drbd_adm_ctx *adm_ctx)
{
	enum drbd_ret_code retcode = NO_ERROR;

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
	} else {
		retcode = adm_del_path(adm_ctx);
		mutex_unlock(&adm_ctx->resource->adm_mutex);
	}
	adm_ctx->result = retcode;
	return 0;
}

int drbd_open_ro_count(struct drbd_resource *resource)
{
	struct drbd_device *device;
	int vnr, open_ro_cnt = 0;

	read_lock_irq(&resource->state_rwlock);
	idr_for_each_entry(&resource->devices, device, vnr) {
		if (!device->writable)
			open_ro_cnt += device->open_cnt;
	}
	read_unlock_irq(&resource->state_rwlock);

	return open_ro_cnt;
}

/* How often to repeat a disconnect that did not conclude. */
#define DISCONNECT_RETRIES 5

static enum drbd_state_rv conn_try_disconnect(struct drbd_connection *connection, bool force,
					      const char *tag, struct drbd_adm_ctx *ctx)
{
	struct drbd_resource *resource = connection->resource;
	enum drbd_conn_state cstate;
	enum drbd_state_rv rv;
	enum chg_state_flags flags = (force ? CS_HARD : 0) | CS_VERBOSE;
	const char *err_str = NULL;
	int retries = 0;
	long t;

	/* A graceful disconnect before may still wait for the peer to close */
	if (force)
		drbd_transport_abort_drain(connection);

repeat:
	rv = change_cstate_tag(connection, C_DISCONNECTING, flags, tag, &err_str);
	switch (rv) {
	case SS_CW_FAILED_BY_PEER:
	case SS_NEED_CONNECTION:
		read_lock_irq(&resource->state_rwlock);
		cstate = connection->cstate[NOW];
		read_unlock_irq(&resource->state_rwlock);
		/* A peer that refused while the connection is up refuses again;
		 * that is an answer, not something to repeat.
		 */
		if (rv == SS_CW_FAILED_BY_PEER && cstate >= C_CONNECTED)
			break;
		/* Below C_CONNECTED the repeat needs no cluster-wide agreement;
		 * connected again, it can be disconnected properly now.
		 * Still: bound the number of retries.
		 */
		if (++retries > DISCONNECT_RETRIES)
			break;
		goto repeat;
	case SS_NO_UP_TO_DATE_DISK:
		if (resource->role[NOW] == R_PRIMARY)
			break;
		/* Most probably udev opened it read-only. That might happen
		   if it was demoted very recently. Wait up to one second. */
		t = wait_event_interruptible_timeout(resource->state_wait,
						     drbd_open_ro_count(resource) == 0,
						     HZ);
		if (t <= 0)
			break;
		goto repeat;
	case SS_IN_TRANSIENT_STATE:
		/* The peer applied our disconnect and closed before our local commit;
		 * repeat once the receiver has left C_UNCONNECTED.
		 */
		if (++retries > DISCONNECT_RETRIES)
			break;
		wait_event_interruptible_timeout(resource->state_wait,
						 connection->cstate[NOW] != C_UNCONNECTED,
						 HZ);
		goto repeat;
	case SS_ALREADY_STANDALONE:
		rv = SS_SUCCESS;
		break;
	case SS_IS_DISKLESS:
	case SS_LOWER_THAN_OUTDATED:
		rv = change_cstate_tag(connection, C_DISCONNECTING, CS_HARD, tag, NULL);
		break;
	case SS_NO_QUORUM:
		if (!(flags & CS_VERBOSE)) {
			flags |= CS_VERBOSE;
			goto repeat;
		}
		break;
	default:
		break;
		/* no special handling necessary */
	}

	if (rv >= SS_SUCCESS)
		wait_event_interruptible_timeout(resource->state_wait,
						 connection->cstate[NOW] == C_STANDALONE,
						 HZ);
	if (err_str) {
		drbd_adm_msg(ctx, "%s", err_str);
		kfree(err_str);
	}

	return rv;
}

/* this can only be called immediately after a successful
 * peer_try_disconnect, within the same resource->adm_mutex */
static void del_connection(struct drbd_connection *connection, const char *tag)
{
	struct drbd_resource *resource = connection->resource;
	struct drbd_peer_device *peer_device;
	enum drbd_state_rv rv2;
	int vnr;

	if (test_bit(C_UNREGISTERED, &connection->flags))
		return;

	/* No one else can reconfigure the network while I am here.
	 * The state handling only uses drbd_thread_stop_nowait(),
	 * we want to really wait here until the receiver is no more.
	 */
	drbd_thread_stop(&connection->receiver);

	/* Race breaker.  This additional state change request may be
	 * necessary, if this was a forced disconnect during a receiver
	 * restart.  We may have "killed" the receiver thread just
	 * after drbd_receiver() returned.  Typically, we should be
	 * C_STANDALONE already, now, and this becomes a no-op.
	 */
	rv2 = change_cstate_tag(connection, C_STANDALONE, CS_VERBOSE | CS_HARD, tag, NULL);
	if (rv2 < SS_SUCCESS)
		drbd_err(connection,
			"unexpected rv2=%d in del_connection()\n",
			rv2);
	/* Make sure the sender thread has actually stopped: state
	 * handling only does drbd_thread_stop_nowait().
	 */
	drbd_thread_stop(&connection->sender);

	mutex_lock(&resource->conf_update);
	drbd_unregister_connection(connection);
	mutex_unlock(&resource->conf_update);

	/*
	 * Flush the resource work queue to make sure that no more
	 * events like state change notifications for this connection
	 * are queued: we want the "destroy" event to come last.
	 */
	drbd_flush_workqueue(&resource->work);

	mutex_lock(&notification_mutex);
	idr_for_each_entry(&connection->peer_devices, peer_device, vnr)
		notify_peer_device_state(NULL, 0, peer_device, NULL,
					 NOTIFY_DESTROY | NOTIFY_CONTINUES);
	notify_connection_state(NULL, 0, connection, NULL, NOTIFY_DESTROY);
	mutex_unlock(&notification_mutex);
	call_rcu(&connection->rcu, drbd_reclaim_connection);
}

static int adm_disconnect(struct drbd_adm_ctx *adm_ctx, bool destroy)
{
	struct drbd_disconnect_parms parms;
	struct drbd_connection *connection;
	struct net *existing_net;
	enum drbd_state_rv rv;
	enum drbd_ret_code retcode = NO_ERROR;
	const char *tag = destroy ? "del-peer" : "disconnect";

	memset(&parms, 0, sizeof(parms));
	if (adm_ctx->d->has_set(adm_ctx, DRBD_NL_SET_DISCONNECT_PARMS)) {
		int err = drbd_adm_overlay_disconnect_parms(adm_ctx, &parms);

		if (err) {
			retcode = ERR_MANDATORY_TAG;
			drbd_adm_msg_overlay_error(adm_ctx, err);
			goto fail;
		}
	}

	existing_net = drbd_net_assigned_to_connection(adm_ctx->connection);
	if (existing_net && !net_eq(adm_ctx->net, existing_net)) {
		drbd_adm_msg(adm_ctx, "%s", "connection assigned to a different network namespace");
		retcode = ERR_INVALID_REQUEST;
		goto fail;
	}

	connection = adm_ctx->connection;
	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto fail;
	}
	rv = conn_try_disconnect(connection, parms.force_disconnect, tag, adm_ctx);
	if (rv >= SS_SUCCESS && destroy)
		del_connection(connection, tag);
	if (rv < SS_SUCCESS)
		retcode = (enum drbd_ret_code)rv;
	else
		retcode = NO_ERROR;
	mutex_unlock(&adm_ctx->resource->adm_mutex);
 fail:
	adm_ctx->result = retcode;
	return 0;
}

int drbd_adm_disconnect(struct drbd_adm_ctx *adm_ctx)
{
	return adm_disconnect(adm_ctx, 0);
}

int drbd_adm_del_peer(struct drbd_adm_ctx *adm_ctx)
{
	return adm_disconnect(adm_ctx, 1);
}

void resync_after_online_grow(struct drbd_peer_device *peer_device)
{
	struct drbd_connection *connection = peer_device->connection;
	struct drbd_device *device = peer_device->device;
	bool sync_source = false;
	s32 peer_id;

	drbd_info(peer_device, "Resync of new storage after online grow\n");
	if (device->resource->role[NOW] != connection->peer_role[NOW])
		sync_source = (device->resource->role[NOW] == R_PRIMARY);
	else if (connection->agreed_pro_version < 111)
		sync_source = test_bit(RESOLVE_CONFLICTS,
				&peer_device->connection->transport.flags);
	else if (get_ldev(device)) {
		/* multiple or no primaries, proto new enough, resolve by node-id */
		s32 self_id = device->ldev->md.node_id;

		put_ldev(device);
		peer_id = peer_device->node_id;

		sync_source = self_id < peer_id ? 1 : 0;
	}

	if (!sync_source && connection->agreed_pro_version < 110) {
		stable_change_repl_state(peer_device, L_WF_SYNC_UUID,
					 CS_VERBOSE | CS_SERIALIZE, "online-grow");
		return;
	}
	drbd_start_resync(peer_device, sync_source ? L_SYNC_SOURCE : L_SYNC_TARGET, "online-grow");
}

sector_t drbd_local_max_size(struct drbd_device *device)
{
	struct drbd_backing_dev *tmp_bdev;
	sector_t s;

	tmp_bdev = kmalloc_obj(struct drbd_backing_dev, GFP_ATOMIC);
	if (!tmp_bdev)
		return 0;

	*tmp_bdev = *device->ldev;
	drbd_md_set_sector_offsets(tmp_bdev);
	s = drbd_get_max_capacity(device, tmp_bdev, false);
	kfree(tmp_bdev);

	return s;
}

/* Only from a cluster whose diskful members are all connected and quiet, and
 * only on the lowest node id among them.
 *
 * Connected, because with dds_flags = 0 the transaction holds the size at the
 * last agreed one while a diskful peer is absent anyway.  A peer configured
 * with "bitmap no" is a client by intent: it agrees to no size and applies
 * whatever is agreed, so it is not waited for.  A client the grow would leave
 * without an UpToDate peer still stops it: it answers the prepare through the
 * one node it is connected to, and the view it reports is short.  Quiet,
 * because growing rewrites the bitmap a running resync reads, which is why
 * drbd_adm_resize() refuses as well; that also keeps two grows from
 * overlapping.  Growing needs no hurry: the next connection, or the end of the
 * resync, arms this again.
 *
 * Lowest node id, so exactly one node starts the transaction: every node that
 * noticed arms itself, and the others would find the size unchanged and abort.
 */
static bool may_start_auto_grow(struct drbd_device *device)
{
	struct drbd_resource *resource = device->resource;
	struct drbd_peer_device *peer_device;
	bool may = true;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		/* a client by intent, see above */
		if (!want_bitmap(peer_device))
			continue;

		if (peer_device->connection->cstate[NOW] != C_CONNECTED ||
		    peer_device->repl_state[NOW] != L_ESTABLISHED ||
		    peer_device->node_id < resource->res_opts.node_id) {
			may = false;
			break;
		}
	}
	rcu_read_unlock();

	return may;
}

/* What a node advertises in P_SIZES is the minimum over the sizes it has
 * cached for its peers, and what it receives feeds that minimum again, so the
 * exchange can only ratchet down.  With three or more nodes the peers that
 * stayed connected keep each other at the size the cluster last agreed on, and
 * a backing device that grew under DRBD never reaches the cluster.  A size
 * transaction is immune to it: every participant answers the prepare with its
 * own drbd_local_max_size(), so no cache takes part in the decision.
 *
 * Runs in the worker, armed from after_state_change();
 * change_cluster_wide_device_size() sleeps.
 */
void drbd_auto_grow(struct drbd_device *device)
{
	sector_t local_max_size, u_size;
	enum determine_dev_size dd;

	if (!get_ldev(device))
		return;

	if (!may_start_auto_grow(device))
		goto out;

	rcu_read_lock();
	u_size = rcu_dereference(device->ldev->disk_conf)->disk_size;
	rcu_read_unlock();

	local_max_size = drbd_local_max_size(device);
	if (u_size)
		local_max_size = min(local_max_size, u_size);
	if (local_max_size <= get_capacity(device->vdisk))
		goto out;
	if (local_max_size == device->auto_grow_asked)
		goto out;

	/* dds_flags = 0: a peer this node can not see keeps whatever it
	 * allowed when the cluster last agreed on a size, so this can never
	 * settle above what an administrative resize would.  Growing past an
	 * absent peer stays the explicit --assume-peer-has-space promise,
	 * which comes with the duty to grow that peer's backend.
	 *
	 * automatic: commit only what every participant applies, and leave
	 * the log to what the transaction changes.
	 */
	device->auto_grow_asked = local_max_size;
	dd = change_cluster_wide_device_size(device, local_max_size, u_size, 0, true, NULL);
	if (dd == DS_2PC_ERR)
		/* A timeout or a competing state change is no answer at all,
		 * so forget what was asked and let the next arming edge ask
		 * again.  Every other outcome answers what this cluster can
		 * do, and stands until a peer connects.
		 */
		device->auto_grow_asked = 0;
	if (dd == DS_2PC_NOT_SUPPORTED)
		dynamic_drbd_dbg(device, "Not growing: a peer is too old for cluster-wide size changes\n");
	drbd_md_sync_if_dirty(device);
out:
	put_ldev(device);
}

int drbd_adm_resize(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_disk_conf *old_disk_conf, *new_disk_conf = NULL;
	struct drbd_resize_parms rs;
	struct drbd_device *device;
	enum determine_dev_size dd;
	bool change_al_layout = false;
	enum dds_flags ddsf;
	sector_t u_size;
	int err, retcode = NO_ERROR;
	struct drbd_peer_device *peer_device;
	bool resolve_by_node_id = true;
	bool has_up_to_date_primary;
	bool traditional_resize = false;
	sector_t local_max_size, wanted_size;

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}
	device = adm_ctx->device;
	if (!get_ldev(device)) {
		retcode = ERR_NO_DISK;
		goto fail;
	}

	memset(&rs, 0, sizeof(struct drbd_resize_parms));
	rs.al_stripes = device->ldev->md.al_stripes;
	rs.al_stripe_size = device->ldev->md.al_stripe_size_4k * 4;
	if (adm_ctx->d->has_set(adm_ctx, DRBD_NL_SET_RESIZE_PARMS)) {
		err = drbd_adm_overlay_resize_parms(adm_ctx, &rs);
		if (err) {
			retcode = ERR_MANDATORY_TAG;
			drbd_adm_msg_overlay_error(adm_ctx, err);
			goto fail_ldev;
		}
	}

	device = adm_ctx->device;
	for_each_peer_device(peer_device, device) {
		if (peer_device->repl_state[NOW] > L_ESTABLISHED) {
			retcode = ERR_RESIZE_RESYNC;
			goto fail_ldev;
		}
	}


	/* Without --size, check the size the device already presents: a backing
	 * device that shrank below it can not hold the data plus the meta data.
	 */
	local_max_size = drbd_local_max_size(device);
	wanted_size = rs.resize_size ? (sector_t)rs.resize_size :
				       get_capacity(device->vdisk);
	if (local_max_size < wanted_size) {
		drbd_err(device, "%s %llu sectors, backend seems only able to support %llu\n",
			 rs.resize_size ? "requested" : "device presents",
			 (unsigned long long)wanted_size,
			 (unsigned long long)local_max_size);
		retcode = ERR_DISK_TOO_SMALL;
		goto fail_ldev;
	}

	/* Maybe I could serve as sync source myself? */
	has_up_to_date_primary =
		device->resource->role[NOW] == R_PRIMARY &&
		device->disk_state[NOW] == D_UP_TO_DATE;

	if (!has_up_to_date_primary) {
		for_each_peer_device(peer_device, device) {
			/* ignore unless connection is fully established */
			if (peer_device->repl_state[NOW] < L_ESTABLISHED)
				continue;
			if (peer_device->connection->agreed_pro_version < 111) {
				resolve_by_node_id = false;
				if (peer_device->connection->peer_role[NOW] == R_PRIMARY
				&&  peer_device->disk_state[NOW] == D_UP_TO_DATE) {
					has_up_to_date_primary = true;
					break;
				}
			}
		}
	}

	if (!has_up_to_date_primary && !resolve_by_node_id) {
		retcode = ERR_NO_PRIMARY;
		goto fail_ldev;
	}

	for_each_peer_device(peer_device, device) {
		struct drbd_connection *connection = peer_device->connection;

		if (rs.no_resync &&
		    connection->cstate[NOW] == C_CONNECTED &&
		    connection->agreed_pro_version < 93) {
			retcode = ERR_NEED_APV_93;
			goto fail_ldev;
		}
	}

	rcu_read_lock();
	u_size = rcu_dereference(device->ldev->disk_conf)->disk_size;
	rcu_read_unlock();
	if (u_size != (sector_t)rs.resize_size) {
		new_disk_conf = kmalloc_obj(struct drbd_disk_conf);
		if (!new_disk_conf) {
			retcode = ERR_NOMEM;
			goto fail_ldev;
		}
	}

	if (device->ldev->md.al_stripes != rs.al_stripes ||
	    device->ldev->md.al_stripe_size_4k != rs.al_stripe_size / 4) {
		u32 al_size_k = rs.al_stripes * rs.al_stripe_size;

		if (al_size_k > (16 * 1024 * 1024)) {
			retcode = ERR_MD_LAYOUT_TOO_BIG;
			goto fail_ldev;
		}

		if (al_size_k < (32768 >> 10)) {
			retcode = ERR_MD_LAYOUT_TOO_SMALL;
			goto fail_ldev;
		}

		/* Removed this pre-condition while merging from 8.4 to 9.0
		if (device->state.conn != C_CONNECTED && !rs.resize_force) {
			retcode = ERR_MD_LAYOUT_CONNECTED;
			goto fail_ldev;
		} */

		change_al_layout = true;
	}

	device->ldev->known_size = drbd_get_capacity(device->ldev->backing_bdev);

	if (new_disk_conf) {
		mutex_lock(&device->resource->conf_update);
		old_disk_conf =
			rcu_dereference_protected(device->ldev->disk_conf,
						  lockdep_is_held(&device->resource->conf_update));
		*new_disk_conf = *old_disk_conf;
		new_disk_conf->disk_size = (sector_t)rs.resize_size;
		rcu_assign_pointer(device->ldev->disk_conf, new_disk_conf);
		mutex_unlock(&device->resource->conf_update);
		kvfree_rcu_mightsleep(old_disk_conf);
		new_disk_conf = NULL;
	}

	ddsf = (rs.resize_force ? DDSF_ASSUME_UNCONNECTED_PEER_HAS_SPACE : 0)
		| (rs.no_resync ? DDSF_NO_RESYNC : 0);

	dd = change_cluster_wide_device_size(device, local_max_size, rs.resize_size, ddsf,
					     false, change_al_layout ? &rs : NULL);
	if (dd == DS_2PC_NOT_SUPPORTED) {
		traditional_resize = true;
		dd = drbd_determine_dev_size(device, 0, ddsf, change_al_layout ? &rs : NULL);
	} else if (dd == DS_UNCHANGED &&
		   drbd_md_ss(device->ldev) != device->ldev->md.md_offset) {
		/* The device keeps its size, but this node's backing device is
		 * not the size it was, which moves internal meta data.  Only
		 * drbd_determine_dev_size() recomputes the layout, and the size
		 * change calls it only when it commits: apply the unchanged size
		 * here so the meta data is written where it now belongs.
		 */
		dd = drbd_determine_dev_size(device, get_capacity(device->vdisk),
					     ddsf | DDSF_2PC, NULL);
	}

	drbd_md_sync_if_dirty(device);
	put_ldev(device);
	if (dd == DS_ERROR) {
		retcode = ERR_NOMEM_BITMAP;
		goto fail;
	} else if (dd == DS_ERROR_SPACE_MD) {
		retcode = ERR_MD_LAYOUT_NO_FIT;
		goto fail;
	} else if (dd == DS_ERROR_SHRINK) {
		retcode = ERR_IMPLICIT_SHRINK;
		goto fail;
	} else if (dd == DS_2PC_ERR) {
		retcode = SS_INTERRUPTED;
		goto fail;
	}

	if (traditional_resize) {
		for_each_peer_device(peer_device, device) {
			if (peer_device->repl_state[NOW] == L_ESTABLISHED) {
				if (dd == DS_GREW)
					set_bit(RESIZE_PENDING, peer_device->flags);
				drbd_send_uuids(peer_device, 0, 0);
				drbd_send_sizes(peer_device, rs.resize_size, ddsf);
			}
		}
	}

 fail:
	mutex_unlock(&adm_ctx->resource->adm_mutex);
 out_no_adm_mutex:
	adm_ctx->result = retcode;
	return 0;

 fail_ldev:
	put_ldev(device);
	kfree(new_disk_conf);
	goto fail;
}

int drbd_adm_resource_opts(struct drbd_adm_ctx *adm_ctx)
{
	enum drbd_ret_code retcode = NO_ERROR;
	struct drbd_res_opts res_opts;
	int err;

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}
	res_opts = adm_ctx->resource->res_opts;
	if (adm_ctx->set_defaults)
		drbd_set_res_opts_defaults(&res_opts);

	err = drbd_adm_overlay_res_opts(adm_ctx, &res_opts);
	if (err && err != -ENOMSG) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto fail;
	}

	if (adm_ctx->d->attr_present(adm_ctx, DRBD_ADM_F_RES_NODE_ID)) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg(adm_ctx, "%s", "cannot change invariant setting");
		goto fail;
	}

	if (res_opts.explicit_drbd8_compat) {
		struct drbd_connection *connection;
		int n_connections = 0;

		for_each_connection(connection, adm_ctx->resource)
			n_connections++;

		if (n_connections > 1) {
			drbd_adm_msg(adm_ctx, "drbd8 compat mode allows one peer at max");
			goto fail;
		}
	}

	if (res_opts.node_id != -1) {
#ifdef CONFIG_DRBD_COMPAT_84
		if (!res_opts.drbd8_compat_mode && res_opts.explicit_drbd8_compat)
			atomic_inc(&nr_drbd8_devices);
		else if (res_opts.drbd8_compat_mode && !res_opts.explicit_drbd8_compat)
			atomic_dec(&nr_drbd8_devices);
#endif
		res_opts.drbd8_compat_mode = res_opts.explicit_drbd8_compat;
	}

	err = set_resource_options(adm_ctx->resource, &res_opts, "resource-options");
	if (err) {
		retcode = ERR_INVALID_REQUEST;
		if (err == -ENOMEM)
			retcode = ERR_NOMEM;
	}

fail:
	mutex_unlock(&adm_ctx->resource->adm_mutex);
out:
	adm_ctx->result = retcode;
	return 0;
}

static enum drbd_state_rv invalidate_resync(struct drbd_peer_device *peer_device)
{
	struct drbd_resource *resource = peer_device->connection->resource;
	enum drbd_state_rv rv;

	drbd_flush_workqueue(&peer_device->connection->sender_work);

	rv = change_repl_state(peer_device, L_STARTING_SYNC_T, CS_SERIALIZE, "invalidate");

	if (rv < SS_SUCCESS && rv != SS_NEED_CONNECTION)
		rv = stable_change_repl_state(peer_device, L_STARTING_SYNC_T,
			CS_VERBOSE | CS_SERIALIZE, "invalidate");

	wait_event_interruptible(resource->state_wait,
				 peer_device->repl_state[NOW] != L_STARTING_SYNC_T);

	return rv;
}

static enum drbd_state_rv invalidate_no_resync(struct drbd_device *device)
{
	struct drbd_resource *resource = device->resource;
	struct drbd_peer_device *peer_device;
	struct drbd_connection *connection;
	unsigned long irq_flags;
	enum drbd_state_rv rv;

	begin_state_change(resource, &irq_flags, CS_VERBOSE);
	for_each_connection(connection, resource) {
		peer_device = conn_peer_device(connection, device->vnr);
		if (peer_device && peer_device->repl_state[NOW] >= L_ESTABLISHED) {
			abort_state_change(resource, &irq_flags);
			return SS_UNKNOWN_ERROR;
		}
	}
	__change_disk_state(device, D_INCONSISTENT);
	rv = end_state_change(resource, &irq_flags, "invalidate");

	if (rv >= SS_SUCCESS) {
		drbd_bitmap_io(device, &drbd_bmio_set_all_n_write,
			       "set_n_write from invalidate",
			       BM_LOCK_CLEAR | BM_LOCK_BULK,
			       NULL);
	}

	return rv;
}

int drbd_adm_invalidate(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_peer_device *sync_from_peer_device = NULL;
	struct drbd_resource *resource;
	struct drbd_device *device;
	int retcode = 0; /* enum drbd_ret_code rsp. enum drbd_state_rv */
	struct drbd_invalidate_parms inv = {
		.sync_from_peer_node_id = -1,
		.reset_bitmap = DRBD_INVALIDATE_RESET_BITMAP_DEF,
	};

	device = adm_ctx->device;

	if (!get_ldev(device)) {
		retcode = ERR_NO_DISK;
		goto out_no_ldev;
	}

	resource = device->resource;

	if (mutex_lock_interruptible(&resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}

	if (adm_ctx->d->has_set(adm_ctx, DRBD_NL_SET_INVALIDATE_PARMS)) {
		int err;

		err = drbd_adm_overlay_invalidate_parms(adm_ctx, &inv);
		if (err) {
			retcode = ERR_MANDATORY_TAG;
			drbd_adm_msg_overlay_error(adm_ctx, err);
			goto out_no_resume;
		}

		if (inv.sync_from_peer_node_id != -1) {
			struct drbd_connection *connection;

			rcu_read_lock();
			connection = drbd_connection_by_node_id(resource,
								inv.sync_from_peer_node_id);
			if (connection)
				sync_from_peer_device = conn_peer_device(connection, device->vnr);
			rcu_read_unlock();
			if (!sync_from_peer_device) {
				retcode = ERR_INVALID_PEER_NODE_ID;
				drbd_adm_msg(adm_ctx, "no peer for sync-from-peer-node-id %d",
					     inv.sync_from_peer_node_id);
				goto out_no_resume;
			}
		}

		if (!inv.reset_bitmap && sync_from_peer_device &&
		    sync_from_peer_device->connection->agreed_pro_version < 120) {
			retcode = ERR_APV_TOO_LOW;
			drbd_adm_msg(adm_ctx, "%s",
				     "Need protocol level 120 to initiate bitmap based resync");
			goto out_no_resume;
		}
	}

	/* If there is still bitmap IO pending, probably because of a previous
	 * resync just being finished, wait for it before requesting a new resync.
	 * Also wait for its after_state_ch(). */
	drbd_suspend_io(device, READ_AND_WRITE);
	wait_event(device->misc_wait, !atomic_read(&device->pending_bitmap_work.n));

	if (sync_from_peer_device) {
		if (inv.reset_bitmap) {
			retcode = invalidate_resync(sync_from_peer_device);
		} else {
			retcode = change_repl_state(sync_from_peer_device, L_WF_BITMAP_T,
					CS_VERBOSE | CS_CLUSTER_WIDE | CS_WAIT_COMPLETE |
					CS_SERIALIZE, "invalidate");
		}
	} else {
		int retry = 3;

		do {
			struct drbd_connection *connection;

			/* Without any peer device, invalidate locally. */
			retcode = SS_NEED_CONNECTION;
			for_each_connection(connection, resource) {
				struct drbd_peer_device *peer_device;

				peer_device = conn_peer_device(connection, device->vnr);
				if (!peer_device)
					continue;

				if (inv.reset_bitmap) {
					retcode = invalidate_resync(peer_device);
				} else {
					if (connection->agreed_pro_version < 120) {
						retcode = ERR_APV_TOO_LOW;
						continue;
					}
					retcode = change_repl_state(peer_device, L_WF_BITMAP_T,
								CS_VERBOSE | CS_CLUSTER_WIDE |
								CS_WAIT_COMPLETE | CS_SERIALIZE,
								"invalidate");
				}
				if (retcode >= SS_SUCCESS)
					goto out;
			}
			if (retcode != SS_NEED_CONNECTION)
				break;

			retcode = invalidate_no_resync(device);
		} while (retcode == SS_UNKNOWN_ERROR && retry--);
	}

out:
	drbd_resume_io(device);
out_no_resume:
	mutex_unlock(&resource->adm_mutex);
out_no_adm_mutex:
	put_ldev(device);
out_no_ldev:
	adm_ctx->result = retcode;
	return 0;
}

static int drbd_bmio_set_susp_al(struct drbd_device *device, struct drbd_peer_device *peer_device)
{
	int rv;

	rv = drbd_bmio_set_n_write(device, peer_device);
	drbd_try_suspend_al(device);
	return rv;
}

static int full_sync_from_peer(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_resource *resource = device->resource;
	int retcode; /* enum drbd_ret_code rsp. enum drbd_state_rv */

	retcode = stable_change_repl_state(peer_device, L_STARTING_SYNC_S, CS_SERIALIZE,
			"invalidate-remote");
	if (retcode < SS_SUCCESS) {
		if (retcode == SS_NEED_CONNECTION && resource->role[NOW] == R_PRIMARY) {
			/* The peer will get a resync upon connect anyways.
			 * Just make that into a full resync. */
			retcode = change_peer_disk_state(peer_device, D_INCONSISTENT,
					CS_VERBOSE | CS_WAIT_COMPLETE | CS_SERIALIZE,
					"invalidate-remote");
			if (retcode >= SS_SUCCESS) {
				if (drbd_bitmap_io(device, &drbd_bmio_set_susp_al,
						   "set_n_write from invalidate_peer",
						   BM_LOCK_CLEAR | BM_LOCK_BULK |
							BM_LOCK_SINGLE_SLOT,
						   peer_device))
					retcode = ERR_IO_MD_DISK;
			}
		} else {
			retcode = stable_change_repl_state(peer_device, L_STARTING_SYNC_S,
					CS_VERBOSE | CS_SERIALIZE, "invalidate-remote");
		}
	}

	return retcode;
}


int drbd_adm_invalidate_peer(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_peer_device *peer_device;
	struct drbd_resource *resource;
	struct drbd_device *device;
	int retcode; /* enum drbd_ret_code rsp. enum drbd_state_rv */
	struct drbd_invalidate_peer_parms inv = {
		.p_reset_bitmap = DRBD_INVALIDATE_RESET_BITMAP_DEF,
	};

	peer_device = adm_ctx->peer_device;
	device = peer_device->device;
	resource = device->resource;

	if (!get_ldev(device)) {
		retcode = ERR_NO_DISK;
		goto out;
	}

	if (mutex_lock_interruptible(&resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}

	if (adm_ctx->d->has_set(adm_ctx, DRBD_NL_SET_INVALIDATE_PEER_PARMS)) {
		int err;

		err = drbd_adm_overlay_invalidate_peer_parms(adm_ctx, &inv);
		if (err) {
			retcode = ERR_MANDATORY_TAG;
			drbd_adm_msg_overlay_error(adm_ctx, err);
			goto out_unlock;
		}
		if (!inv.p_reset_bitmap && peer_device->connection->agreed_pro_version < 120) {
			retcode = ERR_APV_TOO_LOW;
			drbd_adm_msg(adm_ctx, "%s",
				     "Need protocol level 120 to initiate bitmap based resync");
			goto out_unlock;
		}
	}

	drbd_suspend_io(device, READ_AND_WRITE);
	wait_event(device->misc_wait, !atomic_read(&device->pending_bitmap_work.n));
	drbd_flush_workqueue(&peer_device->connection->sender_work);

	if (inv.p_reset_bitmap) {
		retcode = full_sync_from_peer(peer_device);
	} else {
		retcode = change_repl_state(peer_device, L_WF_BITMAP_S,
				CS_VERBOSE | CS_CLUSTER_WIDE | CS_WAIT_COMPLETE | CS_SERIALIZE,
				"invalidate-remote");
	}
	drbd_resume_io(device);

out_unlock:
	mutex_unlock(&resource->adm_mutex);
out_no_adm_mutex:
	put_ldev(device);
out:
	adm_ctx->result = retcode;
	return 0;
}

int drbd_adm_pause_sync(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_peer_device *peer_device;
	enum drbd_ret_code retcode = NO_ERROR;

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}

	peer_device = adm_ctx->peer_device;
	if (change_resync_susp_user(peer_device, true,
			CS_VERBOSE | CS_WAIT_COMPLETE | CS_SERIALIZE) == SS_NOTHING_TO_DO)
		retcode = ERR_PAUSE_IS_SET;

	mutex_unlock(&adm_ctx->resource->adm_mutex);
 out:
	adm_ctx->result = retcode;
	return 0;
}

int drbd_adm_resume_sync(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_peer_device *peer_device;
	enum drbd_ret_code retcode = NO_ERROR;

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}

	peer_device = adm_ctx->peer_device;
	if (change_resync_susp_user(peer_device, false,
			CS_VERBOSE | CS_WAIT_COMPLETE | CS_SERIALIZE) == SS_NOTHING_TO_DO) {

		if (peer_device->repl_state[NOW] == L_PAUSED_SYNC_S ||
		    peer_device->repl_state[NOW] == L_PAUSED_SYNC_T) {
			if (peer_device->resync_susp_dependency[NOW])
				retcode = ERR_PIC_AFTER_DEP;
			else if (peer_device->resync_susp_peer[NOW])
				retcode = ERR_PIC_PEER_DEP;
			else
				retcode = ERR_PAUSE_IS_CLEAR;
		} else {
			retcode = ERR_PAUSE_IS_CLEAR;
		}
	}

	mutex_unlock(&adm_ctx->resource->adm_mutex);
 out:
	adm_ctx->result = retcode;
	return 0;
}

static bool io_drained(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool drained = true;

	if (atomic_read(&device->local_cnt))
		return false;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (atomic_read(&peer_device->ap_pending_cnt)) {
			drained = false;
			break;
		}
	}
	rcu_read_unlock();

	return drained;
}

int drbd_adm_suspend_io(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_resource *resource;
	struct drbd_device *device;
	int retcode = NO_ERROR, vnr, err = 0;
	struct drbd_suspend_io_parms params = {
		.bdev_freeze = true,
		.flush_to_peers = true,
	};

	resource = adm_ctx->device->resource;

	if (adm_ctx->d->has_set(adm_ctx, DRBD_NL_SET_SUSPEND_IO_PARMS)) {
		err = drbd_adm_overlay_suspend_io_parms(adm_ctx, &params);
		if (err) {
			retcode = ERR_MANDATORY_TAG;
			drbd_adm_msg_overlay_error(adm_ctx, err);
			goto out;
		}
	}

	if (mutex_lock_interruptible(&resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}

	idr_for_each_entry(&resource->devices, device, vnr)
		clear_bit(CBT_BITMAPS_FLUSHED, &device->flags);

	idr_for_each_entry(&resource->devices, device, vnr)
		if (params.bdev_freeze && !test_bit(BDEV_FROZEN, &device->flags)) {
			err = bdev_freeze(device->vdisk->part0);
			if (err)
				goto out_thaw;

			set_bit(BDEV_FROZEN, &device->flags);
		}

	retcode = stable_state_change(resource, change_io_susp_user(resource, true,
						CS_VERBOSE | CS_WAIT_COMPLETE | CS_SERIALIZE));
	mutex_unlock(&resource->adm_mutex);
	if (retcode < SS_SUCCESS)
		goto out;

	idr_for_each_entry(&resource->devices, device, vnr) {
		if (wait_event_interruptible(device->misc_wait, io_drained(device))) {
			retcode = ERR_INTR;
			goto out;
		}
	}

	if (!params.flush_to_peers)
		goto out;

	if (wait_for_barrier_acks_interruptible(resource))
		retcode = ERR_INTR;
out:
	adm_ctx->result = retcode;
	return 0;
out_thaw:
	idr_for_each_entry(&resource->devices, device, vnr)
		if (test_and_clear_bit(BDEV_FROZEN, &device->flags))
			bdev_thaw(device->vdisk->part0);

	mutex_unlock(&resource->adm_mutex);
	adm_ctx->result = retcode;
	return err;
}

int drbd_adm_resume_io(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_connection *connection;
	struct drbd_resource *resource;
	struct drbd_device *device, *d;
	unsigned long irq_flags;
	int vnr, retcode; /* enum drbd_ret_code rsp. enum drbd_state_rv */

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}
	device = adm_ctx->device;
	resource = device->resource;
	/* gen-rotate reason: DEGRADE (deferred bump flushed on admin resume-io).
	 * The state change below clears every suspension reason of the resource,
	 * so it finalizes writes held on any of its volumes; the obligation is
	 * per volume, so ask each of them.
	 */
	idr_for_each_entry(&resource->devices, d, vnr)
		drbd_gen_obligation_mint_before_resume(d, 0);
	idr_for_each_entry(&resource->devices, d, vnr)
		drbd_cbt_clear_flushed(d);
	drbd_suspend_io(device, READ_AND_WRITE);
	begin_state_change(resource, &irq_flags, CS_VERBOSE | CS_WAIT_COMPLETE | CS_SERIALIZE);
	__change_io_susp_user(resource, false);
	__change_io_susp_no_data(resource, false);
	for_each_connection(connection, resource)
		__change_io_susp_fencing(connection, false);

	__change_io_susp_quorum(resource, false);
	retcode = end_state_change(resource, &irq_flags, "resume-io");
	drbd_resume_io(device);

	idr_for_each_entry(&resource->devices, device, vnr)
		if (test_and_clear_bit(BDEV_FROZEN, &device->flags))
			bdev_thaw(device->vdisk->part0);

	mutex_unlock(&adm_ctx->resource->adm_mutex);
 out:
	adm_ctx->result = retcode;
	return 0;
}

/* Like io_drained(), but for a caller that holds an ldev reference itself */
static bool writes_drained(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool drained = true;

	if (atomic_read(&device->ap_bio_cnt[WRITE]))
		return false;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		if (atomic_read(&peer_device->ap_pending_cnt)) {
			drained = false;
			break;
		}
	}
	rcu_read_unlock();

	return drained;
}

static bool peer_writes_executing(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool executing = false;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		struct drbd_connection *connection = peer_device->connection;

		if (atomic_read(&connection->active_ee_cnt) ||
		    atomic_read(&connection->backing_ee_cnt)) {
			executing = true;
			break;
		}
	}
	rcu_read_unlock();

	return executing;
}

static bool resync_running(struct drbd_device *device)
{
	struct drbd_peer_device *peer_device;
	bool running = false;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		enum drbd_repl_state repl_state = peer_device->repl_state[NOW];

		if ((repl_state >= L_STARTING_SYNC_S && repl_state <= L_WF_SYNC_UUID) ||
		    repl_is_sync(repl_state)) {
			running = true;
			break;
		}
	}
	rcu_read_unlock();

	return running;
}

/* Write the bitmap and the superblock out, so that a snapshot taken while I/O
 * stays suspended contains every write up to now in the tracking slot. Issued
 * on every node with a disk after suspend-io succeeded on all nodes. After
 * --flush-to-peers=no a write may still reach a Secondary; cbt-start sees it.
 */
int drbd_adm_cbt_flush(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_device *device = adm_ctx->device;
	struct drbd_resource *resource = device->resource;
	enum drbd_ret_code retcode = NO_ERROR;
	int err;

	if (mutex_lock_interruptible(&resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}
	if (!get_ldev(device)) {
		retcode = ERR_NO_DISK;
		goto out_unlock;
	}

	retcode = ERR_INVALID_REQUEST;
	if (test_bit(LEGACY_84_MD, &device->flags) || !device->bitmap) {
		drbd_adm_msg(adm_ctx, "changed block tracking needs v09 meta data and a bitmap");
		goto out_put;
	}
	if (!resource->susp_user[NOW] || !writes_drained(device)) {
		drbd_adm_msg(adm_ctx, "I/O is not suspended and drained by suspend-io");
		goto out_put;
	}
	if (peer_writes_executing(device)) {
		drbd_adm_msg(adm_ctx, "peer writes are still executing on this node");
		goto out_put;
	}
	if (resync_running(device)) {
		drbd_adm_msg(adm_ctx, "a resync is running");
		goto out_put;
	}
	if (device->disk_state[NOW] < D_OUTDATED) {
		drbd_adm_msg(adm_ctx, "the local disk is %s",
			     drbd_disk_str(device->disk_state[NOW]));
		goto out_put;
	}

	set_bit(CBT_BITMAPS_FLUSHED, &device->flags);
	device->cbt_flush_writ_cnt = READ_ONCE(device->writ_cnt);

	err = drbd_bitmap_io(device, &drbd_bm_write, "cbt-flush", BM_LOCK_BULK, NULL);
	if (!err) {
		/* Tell a reader of a snapshot of the meta data that its bitmap
		 * is complete although the activity log is not clean.
		 */
		if (drbd_cbt_bitmap_index(device->ldev) != -1)
			WRITE_ONCE(device->ldev->md.cbt.flags,
				   device->ldev->md.cbt.flags | CBT_BOOKMARK_FLUSHED);
		drbd_md_mark_dirty(device);
		err = drbd_md_sync_if_dirty(device);
	}
	if (err)
		clear_bit(CBT_BITMAPS_FLUSHED, &device->flags);
	retcode = err ? ERR_IO_MD_DISK : NO_ERROR;
out_put:
	put_ldev(device);
out_unlock:
	mutex_unlock(&resource->adm_mutex);
out:
	adm_ctx->result = retcode;
	return 0;
}

/* On a Secondary the position in the write stream is the Primary's dagtag
 * as last received from it, not the dagtag of this node.
 */
static u64 cbt_bookmark_dagtag(struct drbd_resource *resource)
{
	struct drbd_connection *connection;
	u64 dagtag = resource->dagtag_sector;

	if (resource->role[NOW] == R_PRIMARY)
		return dagtag;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource) {
		if (connection->peer_role[NOW] == R_PRIMARY) {
			dagtag = atomic64_read(&connection->last_dagtag_sector);
			break;
		}
	}
	rcu_read_unlock();

	return dagtag;
}

/* A write is in ap_bio_cnt or in the peer request counts until it completes,
 * and in writ_cnt after. Read them in that order, so that one of them has it.
 */
static bool written_since_cbt_flush(struct drbd_device *device)
{
	if (atomic_read(&device->ap_bio_cnt[WRITE]) || peer_writes_executing(device))
		return true;
	/* pairs with the ordered decrement of those counts after writ_cnt += */
	smp_rmb();
	return READ_ONCE(device->writ_cnt) != device->cbt_flush_writ_cnt;
}

/* Start a new changed block tracking interval at the bookmark of the snapshot
 * that was just taken. The snapshot holds the previous interval: the slot was
 * written out by cbt-flush, and nothing was written since.
 */
int drbd_adm_cbt_start(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_device *device = adm_ctx->device;
	struct drbd_cbt_start_parms parms = { };
	enum drbd_ret_code retcode = NO_ERROR;
	struct drbd_md *md;
	int err, cbt_index;

	err = drbd_adm_overlay_cbt_start_parms(adm_ctx, &parms);
	if (err) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto out;
	}

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}
	if (!get_ldev(device)) {
		retcode = ERR_NO_DISK;
		goto out_unlock;
	}
	md = &device->ldev->md;

	retcode = ERR_INVALID_REQUEST;
	if (test_bit(LEGACY_84_MD, &device->flags) || !device->bitmap) {
		drbd_adm_msg(adm_ctx, "changed block tracking needs v09 meta data and a bitmap");
		goto out_put;
	}
	if (device->disk_state[NOW] < D_OUTDATED) {
		drbd_adm_msg(adm_ctx, "the local disk is %s",
			     drbd_disk_str(device->disk_state[NOW]));
		goto out_put;
	}
	if (!device->resource->susp_user[NOW] || !test_bit(CBT_BITMAPS_FLUSHED, &device->flags)) {
		drbd_adm_msg(adm_ctx, "no cbt-flush since suspend-io");
		goto out_put;
	}
	/* A resync that started since cbt-flush merged the peer's slot into
	 * ours and wrote it out as its crash safety; clearing the slot now
	 * would drop that.
	 */
	if (resync_running(device)) {
		drbd_adm_msg(adm_ctx, "a resync is running");
		goto out_put;
	}
	if (written_since_cbt_flush(device)) {
		drbd_adm_msg(adm_ctx, "the backing device was written to after the bitmap flush");
		goto out_put;
	}
	cbt_index = drbd_cbt_bitmap_index(device->ldev);
	if (cbt_index == -1)
		cbt_index = drbd_unallocated_index(device->ldev);
	if (cbt_index == -1) {
		drbd_adm_msg(adm_ctx, "no free bitmap slot");
		goto out_put;
	}

	drbd_bm_lock(device, "cbt-start", BM_LOCK_BULK);
	/* Claim the slot before clearing it. A handshake looks for a vacant
	 * slot without adm_mutex and copies it as the peer's day-0 bitmap;
	 * an empty slot would declare the peer in sync.
	 */
	WRITE_ONCE(md->cbt.bitmap_index, cbt_index);
	/* publishes bitmap_index; pairs with the acquire in drbd_cbt_bitmap_index() */
	smp_store_release(&md->cbt.flags, CBT_BOOKMARK_IN_USE);
	_drbd_bm_clear_many_bits(device, cbt_index, 0, -1UL);
	md->cbt.id = parms.cbt_id;
	md->cbt.bitmap_uuid = drbd_current_uuid(device);
	md->cbt.bitmap_dagtag = cbt_bookmark_dagtag(device->resource);
	md->cbt.since = ktime_divns(ktime_get_real(), NSEC_PER_SEC);
	WRITE_ONCE(md->cbt.flags, CBT_BOOKMARK_IN_USE | CBT_BOOKMARK_FLUSHED);
	/* A write between the check above and the clear lost its bits. */
	smp_mb();
	if (written_since_cbt_flush(device)) {
		WRITE_ONCE(md->cbt.flags, md->cbt.flags | CBT_BOOKMARK_INVALID);
		drbd_warn(device, "changed block tracking: the backing device was written to during cbt-start\n");
	}
	/* Bookmark first: until the cleared slot is on disk, it keeps older bits,
	 * a superset of the writes since the bookmark.
	 */
	drbd_md_mark_dirty(device);
	err = drbd_md_sync_if_dirty(device);
	if (!err)
		err = drbd_bm_write(device, NULL);
	drbd_bm_unlock(device);
	retcode = err ? ERR_IO_MD_DISK : NO_ERROR;
	if (!err)
		drbd_info(device, "changed block tracking started at bookmark %016llX (bitmap slot %d)\n",
			  (unsigned long long)parms.cbt_id, cbt_index);
out_put:
	put_ldev(device);
out_unlock:
	mutex_unlock(&adm_ctx->resource->adm_mutex);
out:
	adm_ctx->result = retcode;
	return 0;
}

int drbd_adm_cbt_stop(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_device *device = adm_ctx->device;
	enum drbd_ret_code retcode = NO_ERROR;
	int err, cbt_index, from_index;
	struct drbd_md *md;

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out;
	}
	if (!get_ldev(device)) {
		retcode = ERR_NO_DISK;
		goto out_unlock;
	}
	md = &device->ldev->md;
	cbt_index = drbd_cbt_bitmap_index(device->ldev);
	if (cbt_index == -1)
		goto out_put;

	drbd_suspend_io(device, WRITE_ONLY);
	if (device->bitmap) {
		drbd_bm_lock(device, "cbt-stop", BM_LOCK_BULK);
		/* An unallocated slot tracks writes since day 0, as
		 * clear_peer_slot() leaves a freed peer slot. Look for one
		 * while ours is still taken.
		 */
		from_index = drbd_unallocated_index(device->ldev);
		WRITE_ONCE(md->cbt.flags, 0);
		if (from_index != -1)
			drbd_bm_copy_slot(device, from_index, cbt_index);
		else
			_drbd_bm_set_many_bits(device, cbt_index, 0, -1UL);
		err = drbd_bm_write(device, NULL);
		drbd_bm_unlock(device);
	} else {
		/* attached without a bitmap: nothing was tracked, no slot to free */
		WRITE_ONCE(md->cbt.flags, 0);
		err = 0;
	}
	/* bitmap_index stays: a writer that saw IN_USE before the store above
	 * reads it afterwards. The slot is a day-0 slot now, a bit more in it
	 * does no harm.
	 */
	md->cbt.id = 0;
	md->cbt.bitmap_uuid = 0;
	md->cbt.bitmap_dagtag = 0;
	md->cbt.since = 0;
	drbd_resume_io(device);
	drbd_md_mark_dirty(device);
	if (!err)
		err = drbd_md_sync_if_dirty(device);
	retcode = err ? ERR_IO_MD_DISK : NO_ERROR;
	if (!err)
		drbd_info(device, "changed block tracking stopped, freed bitmap slot %d\n",
			  cbt_index);
out_put:
	put_ldev(device);
out_unlock:
	mutex_unlock(&adm_ctx->resource->adm_mutex);
out:
	adm_ctx->result = retcode;
	return 0;
}

int drbd_adm_cbt_status(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_device *device = adm_ctx->device;
	struct drbd_cbt_info info = { };
	struct drbd_cbt_md *cbt;

	if (!adm_ctx->d->put_cbt_info) {
		adm_ctx->result = ERR_INVALID_REQUEST;
		return 0;
	}
	if (!get_ldev(device)) {
		adm_ctx->result = ERR_NO_DISK;
		return 0;
	}
	cbt = &device->ldev->md.cbt;
	if (cbt->flags & CBT_BOOKMARK_IN_USE) {
		info.cbt_active = 1;
		info.cbt_valid = !(cbt->flags & CBT_BOOKMARK_INVALID);
		info.cbt_bookmark_id = cbt->id;
		info.cbt_since = cbt->since;
		info.cbt_bitmap_uuid = cbt->bitmap_uuid;
		info.cbt_bitmap_dagtag = cbt->bitmap_dagtag;
	}
	put_ldev(device);

	adm_ctx->result = adm_ctx->d->put_cbt_info(adm_ctx, &info);
	return 0;
}

int drbd_adm_outdate(struct drbd_adm_ctx *adm_ctx)
{
	enum drbd_ret_code retcode = NO_ERROR;

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
	} else {
		retcode = stable_state_change(adm_ctx->device->resource,
			change_disk_state(adm_ctx->device, D_OUTDATED,
				  CS_VERBOSE | CS_WAIT_COMPLETE | CS_SERIALIZE, "outdate", NULL));
		mutex_unlock(&adm_ctx->resource->adm_mutex);
	}
	adm_ctx->result = retcode;
	return 0;
}

void resource_to_statistics(struct drbd_resource_statistics *s, struct drbd_resource *resource)
{
	s->res_stat_write_ordering = resource->write_ordering;
}

int drbd_dump_resources(struct sk_buff *skb, struct netlink_callback *cb,
			const struct drbd_nl_dialect *dialect)
{
	struct drbd_resource *resource;
	struct drbd_resource_info resource_info;
	struct drbd_resource_statistics resource_statistics;
	int err;

	rcu_read_lock();
	if (cb->args[0]) {
		for_each_resource_rcu(resource, &drbd_resources)
			if (resource == (struct drbd_resource *)cb->args[0])
				goto found_resource;
		err = 0;  /* resource was probably deleted */
		goto out;
	}
	resource = list_entry(&drbd_resources,
			      struct drbd_resource, resources);

found_resource:
	list_for_each_entry_continue_rcu(resource, &drbd_resources, resources) {
		goto put_result;
	}
	err = 0;
	goto out;

put_result:
	resource_to_info(&resource_info, resource);
	resource_to_statistics(&resource_statistics, resource);
	err = dialect->emit_resource(skb, cb, resource, &resource_info,
				     &resource_statistics);
	if (err)
		goto out;
	cb->args[0] = (long)resource;

out:
	rcu_read_unlock();
	if (err)
		return err;
	return skb->len;
}

void device_to_statistics(struct drbd_device_statistics *s,
			  struct drbd_device *device)
{
	memset(s, 0, sizeof(*s));
	s->dev_upper_blocked = !may_inc_ap_bio(device);
	if (get_ldev(device)) {
		struct drbd_md *md = &device->ldev->md;
		u64 *history_uuids = (u64 *)s->history_uuids;
		int n;

		spin_lock_irq(&md->uuid_lock);
		s->dev_current_uuid = md->current_uuid;
		BUILD_BUG_ON(sizeof(s->history_uuids) != sizeof(md->history_uuids));
		for (n = 0; n < ARRAY_SIZE(md->history_uuids); n++)
			history_uuids[n] = md->history_uuids[n];
		s->history_uuids_len = sizeof(s->history_uuids);
		spin_unlock_irq(&md->uuid_lock);

		s->dev_disk_flags = md->flags;
		/* originally, this used the bdi congestion framework,
		 * but that was removed in linux 5.18.
		 * so just never report the lower device as congested. */
		s->dev_lower_blocked = false;
		put_ldev(device);
	}
	s->dev_size = get_capacity(device->vdisk);
	s->dev_read = device->read_cnt;
	s->dev_write = device->writ_cnt;
	s->dev_al_writes = device->al_writ_cnt;
	s->dev_bm_writes = device->bm_writ_cnt;
	s->dev_upper_pending = atomic_read(&device->ap_bio_cnt[READ]) +
		atomic_read(&device->ap_bio_cnt[WRITE]);
	s->dev_lower_pending = atomic_read(&device->local_cnt);
	s->dev_al_suspended = test_bit(AL_SUSPENDED, &device->flags);
	s->dev_exposed_data_uuid = device->exposed_data_uuid;
}

static int put_resource_in_arg0(struct netlink_callback *cb, int holder_nr)
{
	if (cb->args[0]) {
		struct drbd_resource *resource =
			(struct drbd_resource *)cb->args[0];
		kref_debug_put(&resource->kref_debug, holder_nr); /* , 6); , 7); */
		kref_put(&resource->kref, drbd_destroy_resource);
	}

	return 0;
}

int drbd_dump_devices_done(struct netlink_callback *cb)
{
	return put_resource_in_arg0(cb, 7);
}

int drbd_dump_devices(struct sk_buff *skb, struct netlink_callback *cb,
		      const struct drbd_nl_dialect *dialect)
{
	struct drbd_resource *resource;
	struct drbd_device *device;
	struct drbd_disk_conf *disk_conf;
	bool have_ldev;
	int minor, err;
	struct drbd_device_info device_info;
	struct drbd_device_statistics device_statistics;
	struct idr *idr_to_search;

	resource = (struct drbd_resource *)cb->args[0];

	rcu_read_lock();
	minor = cb->args[1];
	idr_to_search = resource ? &resource->devices : &drbd_devices;
	device = idr_get_next(idr_to_search, &minor);
	if (!device) {
		err = 0;
		goto out;
	}
	idr_for_each_entry_continue(idr_to_search, device, minor) {
		goto put_result;  /* only one iteration */
	}
	err = 0;
	goto out;  /* no more devices */

put_result:
	device_to_info(&device_info, device);
	device_to_statistics(&device_statistics, device);
	have_ldev = get_ldev_if_state(device, D_FAILED);
	disk_conf = have_ldev ? rcu_dereference(device->ldev->disk_conf) : NULL;
	err = dialect->emit_device(skb, cb, NO_ERROR, device, disk_conf,
				   &device_info, &device_statistics);
	if (have_ldev)
		put_ldev(device);
	if (err)
		goto out;
	cb->args[1] = minor + 1;

out:
	rcu_read_unlock();
	if (err)
		return err;
	return skb->len;
}

int drbd_dump_connections_done(struct netlink_callback *cb)
{
	return put_resource_in_arg0(cb, 6);
}

void connection_to_statistics(struct drbd_connection_statistics *s,
			      struct drbd_connection *connection)
{
	s->conn_congested = test_bit(NET_CONGESTED, &connection->transport.flags);
	s->ap_in_flight = atomic_read(&connection->ap_in_flight);
	s->rs_in_flight = atomic_read(&connection->rs_in_flight);
}

int drbd_dump_connections(struct sk_buff *skb, struct netlink_callback *cb,
			  const struct drbd_nl_dialect *dialect)
{
	struct drbd_resource *resource = NULL, *next_resource;
	struct drbd_connection *connection = NULL;
	struct drbd_net_conf *net_conf, nc_copy;
	int err = 0, retcode;
	struct drbd_connection_info connection_info;
	struct drbd_connection_statistics connection_statistics;

	rcu_read_lock();
	resource = (struct drbd_resource *)cb->args[0];
	if (!resource) {
		if (list_empty(&drbd_resources))
			goto out;
		resource = list_first_entry(&drbd_resources, struct drbd_resource, resources);
		kref_get(&resource->kref);
		kref_debug_get(&resource->kref_debug, 6);
		cb->args[0] = (long)resource;
		cb->args[1] = DRBD_DUMP_ITERATE_RESOURCES;
	}

next_resource:
	rcu_read_unlock();
	if (mutex_lock_interruptible(&resource->conf_update)) {
		kref_debug_put(&resource->kref_debug, 6);
		kref_put(&resource->kref, drbd_destroy_resource);
		resource = NULL;
		/* Drop the stale pointer so that neither a subsequent dump
		 * round nor the done() callback uses the reference we just
		 * dropped.
		 */
		cb->args[0] = 0;
		cb->args[2] = 0;
		retcode = ERR_INTR;
		rcu_read_lock();
		goto put_result;
	}
	rcu_read_lock();
	if (cb->args[2]) {
		for_each_connection_rcu(connection, resource)
			if (connection == (struct drbd_connection *)cb->args[2])
				goto found_connection;
		/* connection was probably deleted */
		goto no_more_connections;
	}
	connection = list_entry(&resource->connections, struct drbd_connection, connections);

found_connection:
	list_for_each_entry_continue_rcu(connection, &resource->connections, connections) {
		retcode = NO_ERROR;
		goto put_result;  /* only one iteration */
	}

no_more_connections:
	if (cb->args[1] == DRBD_DUMP_ITERATE_RESOURCES) {
		for_each_resource_rcu(next_resource, &drbd_resources) {
			if (next_resource == resource)
				goto found_resource;
		}
		/* resource was probably deleted */
	}
	goto out;

found_resource:
	list_for_each_entry_continue_rcu(next_resource, &drbd_resources, resources) {
		mutex_unlock(&resource->conf_update);
		kref_debug_put(&resource->kref_debug, 6);
		kref_put(&resource->kref, drbd_destroy_resource);
		resource = next_resource;
		kref_get(&resource->kref);
		kref_debug_get(&resource->kref_debug, 6);
		cb->args[0] = (long)resource;
		cb->args[2] = 0;
		goto next_resource;
	}
	goto out;  /* no more resources */

put_result:
	net_conf = NULL;
	if (retcode == NO_ERROR) {
		struct drbd_net_conf *nc = rcu_dereference(connection->transport.net_conf);

		if (nc) {
			nc_copy = *nc;
			if (!capable(CAP_SYS_ADMIN)) {
				memset(nc_copy.shared_secret, 0,
				       sizeof(nc_copy.shared_secret));
				nc_copy.shared_secret_len = 0;
			}
			net_conf = &nc_copy;
		}
		connection_to_info(&connection_info, connection);
		connection_to_statistics(&connection_statistics, connection);
	}
	err = dialect->emit_connection(skb, cb, retcode, resource, connection, net_conf,
				       &connection_info, &connection_statistics);
	if (err)
		goto out;
	if (retcode == NO_ERROR)
		cb->args[2] = (long)connection;

out:
	rcu_read_unlock();
	if (resource)
		mutex_unlock(&resource->conf_update);
	if (err)
		return err;
	return skb->len;
}

void peer_device_to_statistics(struct drbd_peer_device_statistics *s,
			       struct drbd_peer_device *pd)
{
	struct drbd_device *device = pd->device;
	struct drbd_md *md;
	struct drbd_peer_md *peer_md;
	struct drbd_bitmap *bm;
	unsigned long now = jiffies;
	unsigned long rs_left = 0;
	int i;

	/* userspace should get "future proof" units,
	 * convert to sectors or milli seconds as appropriate */

	memset(s, 0, sizeof(*s));
	s->peer_dev_received = pd->recv_cnt;
	s->peer_dev_sent = pd->send_cnt;
	s->peer_dev_pending = atomic_read(&pd->ap_pending_cnt) +
			      atomic_read(&pd->rs_pending_cnt);
	s->peer_dev_unacked = atomic_read(&pd->unacked_cnt);
	s->peer_dev_uuid_flags = pd->uuid_flags;

	/* Below are resync / verify / bitmap / meta data stats.
	 * Without disk, we don't have those.
	 */
	if (!get_ldev(device))
		return;

	md = &device->ldev->md;
	peer_md = &md->peers[pd->node_id];

	spin_lock_irq(&md->uuid_lock);
	s->peer_dev_bitmap_uuid = peer_md->bitmap_uuid;
	spin_unlock_irq(&md->uuid_lock);
	s->peer_dev_flags = peer_md->flags;

	/* A disk attached without a bitmap has no out-of-sync, resync or
	 * verify state to report, and no bm_block_shift to convert with.
	 */
	bm = device->bitmap;
	if (!bm) {
		put_ldev(device);
		return;
	}

	s->peer_dev_out_of_sync = bm_bit_to_sect(bm, drbd_bm_total_weight(pd));

	if (is_verify_state(pd, NOW)) {
		rs_left = bm_bit_to_sect(bm, atomic64_read(&pd->ov_left));
		s->peer_dev_ov_start_sector = pd->ov_start_sector;
		s->peer_dev_ov_stop_sector = pd->ov_stop_sector;
		s->peer_dev_ov_position = pd->ov_position;
		s->peer_dev_ov_left = bm_bit_to_sect(bm, atomic64_read(&pd->ov_left));
		s->peer_dev_ov_skipped = bm_bit_to_sect(bm, pd->ov_skipped);
	} else if (is_sync_state(pd, NOW)) {
		rs_left = s->peer_dev_out_of_sync - bm_bit_to_sect(bm, pd->rs_failed);
		s->peer_dev_resync_failed = bm_bit_to_sect(bm, pd->rs_failed);
		s->peer_dev_rs_same_csum = bm_bit_to_sect(bm, pd->rs_same_csum);
	}

	if (rs_left) {
		enum drbd_repl_state repl_state = pd->repl_state[NOW];

		if (repl_state == L_SYNC_TARGET || repl_state == L_VERIFY_S)
			s->peer_dev_rs_c_sync_rate = pd->c_sync_rate;

		s->peer_dev_rs_total = bm_bit_to_sect(bm, pd->rs_total);

		s->peer_dev_rs_dt_start_ms = jiffies_to_msecs(now - pd->rs_start);
		s->peer_dev_rs_paused_ms = jiffies_to_msecs(pd->rs_paused);

		i = (pd->rs_last_mark + 2) % DRBD_SYNC_MARKS;
		s->peer_dev_rs_dt0_ms = jiffies_to_msecs(now - pd->rs_mark_time[i]);
		s->peer_dev_rs_db0_sectors = bm_bit_to_sect(bm, pd->rs_mark_left[i]) - rs_left;

		i = (pd->rs_last_mark + DRBD_SYNC_MARKS-1) % DRBD_SYNC_MARKS;
		s->peer_dev_rs_dt1_ms = jiffies_to_msecs(now - pd->rs_mark_time[i]);
		s->peer_dev_rs_db1_sectors = bm_bit_to_sect(bm, pd->rs_mark_left[i]) - rs_left;

		/* long term average:
		 * dt = rs_dt_start_ms - rs_paused_ms;
		 * db = rs_total - rs_left, which is
		 *   rs_total - (ov_left? ov_left : out_of_sync - rs_failed)
		 */
	}

	put_ldev(device);
}

int drbd_dump_peer_devices_done(struct netlink_callback *cb)
{
	return put_resource_in_arg0(cb, 9);
}

int drbd_dump_peer_devices(struct sk_buff *skb, struct netlink_callback *cb,
			   const struct drbd_nl_dialect *dialect)
{
	struct drbd_resource *resource;
	struct drbd_device *device;
	struct drbd_peer_device *peer_device = NULL;
	struct drbd_peer_device_info peer_device_info;
	struct drbd_peer_device_statistics peer_device_statistics;
	struct drbd_peer_device_conf *peer_device_conf;
	int minor, err;
	struct idr *idr_to_search;

	resource = (struct drbd_resource *)cb->args[0];

	rcu_read_lock();
	minor = cb->args[1];
	idr_to_search = resource ? &resource->devices : &drbd_devices;
	device = idr_find(idr_to_search, minor);
	if (!device) {
next_device:
		minor++;
		cb->args[2] = 0;
		device = idr_get_next(idr_to_search, &minor);
		if (!device) {
			err = 0;
			goto out;
		}
	}
	if (cb->args[2]) {
		for_each_peer_device_rcu(peer_device, device)
			if (peer_device == (struct drbd_peer_device *)cb->args[2])
				goto found_peer_device;
		/* peer device was probably deleted */
		goto next_device;
	}
	/* Make peer_device point to the list head (not the first entry). */
	peer_device = list_entry(&device->peer_devices, struct drbd_peer_device, peer_devices);

found_peer_device:
	list_for_each_entry_continue_rcu(peer_device, &device->peer_devices, peer_devices) {
		goto put_result;  /* only one iteration */
	}
	goto next_device;

put_result:
	peer_device_to_info(&peer_device_info, peer_device);
	peer_device_to_statistics(&peer_device_statistics, peer_device);
	peer_device_conf = rcu_dereference(peer_device->conf);
	err = dialect->emit_peer_device(skb, cb, NO_ERROR, peer_device, minor,
					&peer_device_info, &peer_device_statistics,
					peer_device_conf);
	if (err)
		goto out;
	cb->args[1] = minor;
	cb->args[2] = (long)peer_device;

out:
	rcu_read_unlock();
	if (err)
		return err;
	return skb->len;
}

int drbd_dump_paths_done(struct netlink_callback *cb)
{
	return put_resource_in_arg0(cb, 10);
}

int drbd_dump_paths(struct sk_buff *skb, struct netlink_callback *cb,
		    const struct drbd_nl_dialect *dialect)
{
	struct drbd_resource *resource = NULL, *next_resource;
	struct drbd_connection *connection = NULL;
	struct drbd_path *path = NULL;
	struct drbd_nl_path_info path_info;
	int err = 0;

	rcu_read_lock();
	resource = (struct drbd_resource *)cb->args[0];
	if (!resource) {
		if (list_empty(&drbd_resources))
			goto out;
		resource = list_first_entry(&drbd_resources, struct drbd_resource, resources);
		kref_get(&resource->kref);
		kref_debug_get(&resource->kref_debug, 10);
		cb->args[0] = (long)resource;
		cb->args[1] = DRBD_DUMP_ITERATE_RESOURCES;
	}

next_resource:
	rcu_read_unlock();
	mutex_lock(&resource->conf_update);
	rcu_read_lock();
	if (cb->args[2]) {
		for_each_connection_rcu(connection, resource) {
			list_for_each_entry_rcu(path, &connection->transport.paths, list)
				if (path == (struct drbd_path *)cb->args[2])
					goto found_path;
		}
		/* path was probably deleted */
		goto no_more_paths;
	}

	connection = first_connection(resource);
	if (!connection)
		goto no_more_paths;

	path = list_entry(&connection->transport.paths, struct drbd_path, list);

found_path:
	/* Advance to next path in connection. */
	list_for_each_entry_continue_rcu(path, &connection->transport.paths, list) {
		goto put_result;  /* only one iteration */
	}

	/* Advance to next connection. */
	list_for_each_entry_continue_rcu(connection, &resource->connections, connections) {
		path = first_path(connection);
		if (!path)
			continue;
		goto put_result;
	}

no_more_paths:
	if (cb->args[1] == DRBD_DUMP_ITERATE_RESOURCES) {
		for_each_resource_rcu(next_resource, &drbd_resources) {
			if (next_resource == resource)
				goto found_resource;
		}
		/* resource was probably deleted */
	}
	goto out;

found_resource:
	list_for_each_entry_continue_rcu(next_resource, &drbd_resources, resources) {
		mutex_unlock(&resource->conf_update);
		kref_debug_put(&resource->kref_debug, 10);
		kref_put(&resource->kref, drbd_destroy_resource);
		resource = next_resource;
		kref_get(&resource->kref);
		kref_debug_get(&resource->kref_debug, 10);
		cb->args[0] = (long)resource;
		cb->args[2] = 0;
		goto next_resource;
	}
	goto out;  /* no more resources */

put_result:
	path_info.path_established = test_bit(TR_ESTABLISHED, &path->flags);
	err = dialect->emit_path(skb, cb, NO_ERROR, resource, connection, path, &path_info);
	if (err)
		goto out;
	cb->args[2] = (long)path;

out:
	rcu_read_unlock();
	if (resource)
		mutex_unlock(&resource->conf_update);
	if (err)
		return err;
	return skb->len;
}

int drbd_adm_get_timeout_type(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_peer_device *peer_device;
	enum drbd_timeout_flag timeout_type;

	peer_device = adm_ctx->peer_device;

	timeout_type =
		peer_device->disk_state[NOW] == D_OUTDATED ? UT_PEER_OUTDATED :
		test_bit(USE_DEGR_WFC_T, peer_device->flags) ? UT_DEGRADED :
		UT_DEFAULT;

	adm_ctx->result = adm_ctx->d->put_timeout_type(adm_ctx, timeout_type);
	return 0;
}

static enum drbd_ret_code check_verify_alg_matches_peer(struct drbd_peer_device *peer_device,
							struct drbd_adm_ctx *ctx)
{
	struct drbd_connection *connection = peer_device->connection;
	struct drbd_resource *resource = connection->resource;
	enum drbd_ret_code retcode = NO_ERROR;
	struct drbd_net_conf *nc;

	mutex_lock(&resource->conf_update);
	nc = connection->transport.net_conf;
	if (connection->agreed_pro_version >= 88 &&
	    peer_device->repl_state[NOW] >= L_ESTABLISHED &&
	    nc && nc->verify_alg[0] &&
	    strcmp(nc->verify_alg, connection->peer_verify_alg)) {
		drbd_adm_msg(ctx,
			"Online verify refused: local verify-alg \"%s\" differs from peer verify-alg \"%s\"",
			nc->verify_alg, connection->peer_verify_alg);
		retcode = ERR_VERIFY_ALG;
	}
	mutex_unlock(&resource->conf_update);

	return retcode;
}

int drbd_adm_start_ov(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_device *device;
	struct drbd_peer_device *peer_device;
	enum drbd_ret_code retcode = NO_ERROR;
	enum drbd_state_rv rv;
	struct drbd_start_ov_parms parms;

	peer_device = adm_ctx->peer_device;
	device = peer_device->device;

	/* resume from last known position, if possible */
	parms.ov_start_sector = peer_device->ov_start_sector;
	parms.ov_stop_sector = ULLONG_MAX;
	if (adm_ctx->d->has_set(adm_ctx, DRBD_NL_SET_START_OV_PARMS)) {
		int err = drbd_adm_overlay_start_ov_parms(adm_ctx, &parms);

		if (err) {
			retcode = ERR_MANDATORY_TAG;
			drbd_adm_msg_overlay_error(adm_ctx, err);
			goto out;
		}
	}
	if (!get_ldev(device)) {
		retcode = ERR_NO_DISK;
		goto out;
	}
	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_put_ldev;
	}

	retcode = check_verify_alg_matches_peer(peer_device, adm_ctx);
	if (retcode != NO_ERROR) {
		mutex_unlock(&adm_ctx->resource->adm_mutex);
		goto out_put_ldev;
	}

	/* w_make_ov_request expects position to be aligned */
	peer_device->ov_start_sector = parms.ov_start_sector & ~(bm_sect_per_bit(device->bitmap)-1);
	peer_device->ov_stop_sector = parms.ov_stop_sector;

	/* If there is still bitmap IO pending, e.g. previous resync or verify
	 * just being finished, wait for it before requesting a new resync. */
	drbd_suspend_io(device, READ_AND_WRITE);
	wait_event(device->misc_wait, !atomic_read(&device->pending_bitmap_work.n));
	rv = stable_change_repl_state(peer_device,
		L_VERIFY_S, CS_VERBOSE | CS_WAIT_COMPLETE | CS_SERIALIZE, "verify");
	drbd_resume_io(device);

	mutex_unlock(&adm_ctx->resource->adm_mutex);
	put_ldev(device);
	adm_ctx->result = rv;
	return 0;

out_put_ldev:
	put_ldev(device);
out:
	adm_ctx->result = retcode;
	return 0;
}

static bool should_skip_initial_sync(struct drbd_peer_device *peer_device)
{
	return peer_device->repl_state[NOW] == L_ESTABLISHED &&
	       peer_device->connection->agreed_pro_version >= 90 &&
	       drbd_current_uuid(peer_device->device) == UUID_JUST_CREATED;
}

int drbd_adm_new_c_uuid(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_device *device;
	struct drbd_peer_device *peer_device;
	enum drbd_ret_code retcode = NO_ERROR;
	int err;
	struct drbd_new_c_uuid_parms args;
	u64 nodes = 0, diskful = 0;

	device = adm_ctx->device;
	memset(&args, 0, sizeof(args));
	if (adm_ctx->d->has_set(adm_ctx, DRBD_NL_SET_NEW_C_UUID_PARMS)) {
		err = drbd_adm_overlay_new_c_uuid_parms(adm_ctx, &args);
		if (err) {
			retcode = ERR_MANDATORY_TAG;
			drbd_adm_msg_overlay_error(adm_ctx, err);
			goto out_no_adm_mutex;
		}
	}

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}
	if (down_interruptible(&device->resource->state_sem)) {
		retcode = ERR_INTR;
		goto out_no_state_sem;
	}

	if (!get_ldev(device)) {
		retcode = ERR_NO_DISK;
		goto out;
	}

	/* this is "skip initial sync", assume to be clean */
	for_each_peer_device(peer_device, device) {
		if ((args.clear_bm || args.force_resync) && should_skip_initial_sync(peer_device)) {
			if (peer_device->disk_state[NOW] >= D_INCONSISTENT) {
				drbd_info(peer_device, "Preparing to %s initial sync\n",
					  args.clear_bm ? "skip" : "force");
				diskful |= NODE_MASK(peer_device->node_id);
			}
			nodes |= NODE_MASK(peer_device->node_id);
		} else if (peer_device->repl_state[NOW] != L_OFF) {
			retcode = ERR_CONNECTED;
			goto out_dec;
		}
	}

	/* gen-rotate reason: OTHER (admin new-current-uuid) */
	/* New current, previous to UI_BITMAP */
	drbd_uuid_new_current_by_user(device, args.clear_bm);

	if (args.force_resync) {
		unsigned long irq_flags;

		begin_state_change(device->resource, &irq_flags, CS_VERBOSE);
		__change_disk_state(device, D_UP_TO_DATE);
		end_state_change(device->resource, &irq_flags, "new-c-uuid");

		for_each_peer_device(peer_device, device) {
			if (NODE_MASK(peer_device->node_id) & nodes) {
				if (NODE_MASK(peer_device->node_id) & diskful) {
					drbd_info(peer_device, "Forcing resync");
					set_bit(CONSIDER_RESYNC, peer_device->flags);
					drbd_send_uuids(peer_device, UUID_FLAG_RESYNC, 0);
					drbd_send_current_state(peer_device);
				} else {
					drbd_send_uuids(peer_device, 0, 0);
				}

				drbd_print_uuids(peer_device, "forced resync UUID");
			}
		}
	}

	if (args.clear_bm) {
		unsigned long irq_flags;

		err = drbd_bitmap_io(device, &drbd_bmio_clear_all_n_write,
			"clear_n_write from new_c_uuid", BM_LOCK_ALL, NULL);
		if (err) {
			drbd_err(device, "Writing bitmap failed with %d\n", err);
			retcode = ERR_IO_MD_DISK;
		}
		for_each_peer_device(peer_device, device) {
			if (NODE_MASK(peer_device->node_id) & nodes) {
				_drbd_uuid_set_bitmap(peer_device, 0);
				drbd_send_uuids(peer_device, UUID_FLAG_SKIP_INITIAL_SYNC, 0);
				/* The peer adopts our new UUID but does not send its
				 * UUID back, so update our cached record here to
				 * avoid a stale mismatch in sanitize_state().
				 */
				peer_device->current_uuid = drbd_current_uuid(device);
				drbd_print_uuids(peer_device, "cleared bitmap UUID");
			}
		}
		begin_state_change(device->resource, &irq_flags, CS_VERBOSE);
		__change_disk_state(device, D_UP_TO_DATE);
		for_each_peer_device(peer_device, device) {
			if (NODE_MASK(peer_device->node_id) & diskful)
				__change_peer_disk_state(peer_device, D_UP_TO_DATE);
		}
		end_state_change(device->resource, &irq_flags, "new-c-uuid");
	}

	drbd_md_sync_if_dirty(device);
out_dec:
	put_ldev(device);
out:
	up(&device->resource->state_sem);
out_no_state_sem:
	mutex_unlock(&adm_ctx->resource->adm_mutex);
out_no_adm_mutex:
	adm_ctx->result = retcode;
	return 0;
}

/* name: a resource or connection name
 * Comes from a NLA_NUL_STRING, and already passed validate_nla().
 * It is known to be NUL-terminated within the bounds of our defined netlink
 * attribute policy.
 *
 * It must not be empty.
 * It must not be the literal "all".
 *
 * If strict:
 * Only allow strict ascii alnum [0-9A-Za-z]
 * and some hand selected punctuation characters
 *
 * If non strict:
 * It must not contain '/', we use it as directory name in debugfs.
 * It shall not contain "control characters" or space, as those may confuse
 * utils when trying to parse the output of "drbdsetup events2" or similar.
 * Otherwise, we don't care, it may be any tag that makes sense to userland,
 * we do not enforce strict ascii or any other "encoding".
 */
static enum drbd_ret_code drbd_check_name_str(const char *name, const bool strict)
{
	unsigned char c;

	if (name == NULL || name[0] == 0)
		return ERR_MANDATORY_TAG;

	/* Tools reserve the literal "all" to mean what you would expect. */
	/* If we want to get really paranoid,
	 * we could add a number of "reserved" names,
	 * like the *_state_names defined in drbd_strings.c */
	if (memcmp("all", name, 4) == 0)
		return ERR_INVALID_REQUEST;

	while ((c = *name++)) {
		if (c == '/' || c <= ' ' || c == '\x7f')
			return ERR_INVALID_REQUEST;
		if (strict) {
			switch (c) {
			case '0' ... '9':
			case 'A' ... 'Z':
			case 'a' ... 'z':
				/* if you change this, also change "strict_pattern" below */
			case '+': case '-': case '.': case '_':
				break;
			default:
				return ERR_INVALID_REQUEST;
			}
		}
	}
	return NO_ERROR;
}

int param_set_drbd_strict_names(const char *val, const struct kernel_param *kp)
{
	int err = 0;
	bool new_value;
	bool orig_value = *(bool *)kp->arg;
	struct kernel_param dummy_kp = *kp;

	dummy_kp.arg = &new_value;

	err = param_set_bool(val, &dummy_kp);
	if (err || new_value == orig_value)
		return err;

	if (new_value) {
		struct drbd_resource *resource;
		struct drbd_connection *connection;
		int non_strict_cnt = 0;

		/* If we transition from "not enforced" to "enforcing strict names",
		 * we complain about all "non-strict names" that still exist,
		 * but intentionally still enable the enforcing.
		 *
		 * That way we can prevent new "non-strict" from being created,
		 * while allowing us to clean up the existing ones at some
		 * "convenient time" later.
		 */
		rcu_read_lock();
		for_each_resource_rcu(resource, &drbd_resources) {
			for_each_connection_rcu(connection, resource) {
				char *name = rcu_dereference(connection->transport.net_conf)->name;

				if (drbd_check_name_str(name, true) == NO_ERROR)
					continue;
				drbd_info(connection, "non-strict name still in use\n");
				++non_strict_cnt;
			}
			if (drbd_check_name_str(resource->name, true) == NO_ERROR)
				continue;
			drbd_info(resource, "non-strict name still in use\n");
			++non_strict_cnt;
		}
		rcu_read_unlock();
		if (non_strict_cnt)
			pr_notice("%u non-strict names still in use\n", non_strict_cnt);
	}
	if (!err) {
		*(bool *)kp->arg = new_value;
		pr_info("%s strict name checks\n", new_value ? "enabled" : "disabled");
	}
	return err;
}

static void drbd_msg_put_name_error(struct drbd_adm_ctx *ctx, enum drbd_ret_code ret_code)
{
	char *strict_pattern = " (strict_names=1 allows only [0-9A-Za-z+._-])";
	char *non_strict_pat = " (disallowed: ascii control, space, slash)";

	if (ret_code == NO_ERROR)
		return;
	if (ret_code == ERR_INVALID_REQUEST) {
		drbd_adm_msg(ctx, "invalid name%s",
			drbd_strict_names ? strict_pattern : non_strict_pat);
	} else if (ret_code == ERR_MANDATORY_TAG) {
		drbd_adm_msg(ctx, "%s", "name missing");
	} else if (ret_code == ERR_ALREADY_EXISTS) {
		drbd_adm_msg(ctx, "%s", "name already exists");
	} else {
		drbd_adm_msg(ctx, "%s", "unhandled error in drbd_check_name_str");
	}
}

static enum drbd_ret_code drbd_check_resource_name(struct drbd_adm_ctx *const adm_ctx)
{
	enum drbd_ret_code ret_code = drbd_check_name_str(adm_ctx->resource_name, drbd_strict_names);

	drbd_msg_put_name_error(adm_ctx, ret_code);
	return ret_code;
}

void resource_to_info(struct drbd_resource_info *info, struct drbd_resource *resource)
{
	info->res_role = resource->role[NOW];
	info->res_susp = resource->susp_user[NOW];
	info->res_susp_nod = resource->susp_nod[NOW];
	info->res_susp_fen = is_suspended_fen(resource, NOW);
	info->res_susp_quorum = resource->susp_quorum[NOW];
	info->res_fail_io = resource->fail_io[NOW];
#ifdef CONFIG_DRBD_COMPAT_84
	/*
	 * This snapshot has no "before" state of its own (unlike
	 * notify_resource_state_change()'s state_change-derived one, drbd_
	 * state.c) -- every caller of this function reports the live state
	 * as either a fresh object or an out-of-band status reply, not a
	 * transition. old == new here so a v1 dialect fused event, if one
	 * is ever built from this snapshot, reports no change and
	 * compat84_event_flush() skips it rather than printing a
	 * fabricated transition. Combines susp_user/susp_quorum/susp_uuid
	 * the same way drbd_get_resource_state()'s own .susp does, since
	 * res_susp above is susp_user alone.
	 */
	info->old_res_role = info->res_role;
	info->old_res_susp = resource->susp_user[NOW] || resource->susp_quorum[NOW] ||
		resource->susp_uuid[NOW];
	info->old_res_susp_nod = info->res_susp_nod;
	info->old_res_susp_fen = info->res_susp_fen;
#endif
}

int drbd_adm_new_resource(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_resource *resource;
	enum drbd_ret_code retcode = NO_ERROR;
	struct drbd_res_opts res_opts;
	int err;

	mutex_lock(&resources_mutex);

	drbd_set_res_opts_defaults(&res_opts);
	res_opts.node_id = -1;
	err = drbd_adm_overlay_res_opts(adm_ctx, &res_opts);
	/*
	 * -ENOMSG here means the whole RESOURCE_OPTS container was absent
	 * from the request. Only the v1 (8.4) dialect's plain "new-resource"
	 * legitimately does that: an 8.4 resource has no node id to send, so
	 * force_drbd8_compat (set only by the v1 adapter) is the signal that
	 * this is such a request. Legacy and drbd2 both require RESOURCE_OPTS
	 * with a node id and must keep rejecting its absence exactly as
	 * before, so the tolerance is conditional on force_drbd8_compat
	 * rather than blanket: res_opts.node_id is seeded to the sentinel -1
	 * just above, which happens to wrap to UINT_MAX (node_id is __u32)
	 * and so still trips the node_id >= DRBD_NODE_ID_MAX check below for
	 * legacy/drbd2 even without this guard -- but that is an incidental
	 * property of the field's type, not a designed guarantee, and must
	 * not be the only thing standing between an unset node id and a
	 * created resource.
	 */
	if (err && !(err == -ENOMSG && adm_ctx->force_drbd8_compat)) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto out;
	}

	/* ERR_ALREADY_EXISTS? */
	if (adm_ctx->resource)
		goto out;

	retcode = drbd_check_resource_name(adm_ctx);
	if (retcode != NO_ERROR)
		goto out;

	/*
	 * Record it as explicit, too: drbd_adm_resource_opts() re-derives
	 * drbd8_compat_mode from explicit_drbd8_compat once node_id is set.
	 */
	if (adm_ctx->force_drbd8_compat)
		res_opts.explicit_drbd8_compat = true;
	if (res_opts.explicit_drbd8_compat)
		res_opts.drbd8_compat_mode = true;

	/*
	 * In compat mode, node_id may also be -1: the node ids are then set
	 * up from the peer node id of the first path (adm_add_path()).
	 */
	if (res_opts.node_id >= DRBD_NODE_ID_MAX &&
	    !(res_opts.drbd8_compat_mode && res_opts.node_id == -1)) {
		pr_err("drbd: invalid node id (%u)\n", res_opts.node_id);
		retcode = ERR_INVALID_REQUEST;
		goto out;
	}

	if (res_opts.drbd8_compat_mode) {
#ifdef CONFIG_DRBD_COMPAT_84
		pr_info("drbd: running in DRBD 8 compatibility mode.\n");
		/*
		 * That means we ignore the value of node_id for now. That
		 * will be set to an actual value when the resource is
		 * connected later.
		 */
		atomic_inc(&nr_drbd8_devices);
		res_opts.auto_promote = false;
#else
		drbd_adm_msg(adm_ctx, "%s", "CONFIG_DRBD_COMPAT_84 not enabled");
		goto out;
#endif
	}

	if (!try_module_get(THIS_MODULE)) {
		pr_err("drbd: Could not get a module reference\n");
		retcode = ERR_INVALID_REQUEST;
		goto out;
	}

	resource = drbd_create_resource(adm_ctx->resource_name, &res_opts);
	mutex_unlock(&resources_mutex);

	if (resource) {
		struct drbd_resource_info resource_info;

		mutex_lock(&notification_mutex);
		resource_to_info(&resource_info, resource);
		notify_resource_state(NULL, 0, resource, &resource_info, NULL, NOTIFY_CREATE);
		mutex_unlock(&notification_mutex);
	} else {
		module_put(THIS_MODULE);
		retcode = ERR_NOMEM;
	}
	goto out_no_unlock;
out:
	mutex_unlock(&resources_mutex);
out_no_unlock:
	adm_ctx->result = retcode;
	return 0;
}

int drbd_adm_new_minor(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_device_conf device_conf;
	struct drbd_resource *resource;
	struct drbd_device *device;
	enum drbd_ret_code retcode = NO_ERROR;
	int err;

	drbd_set_device_conf_defaults(&device_conf);
	err = drbd_adm_overlay_device_conf(adm_ctx, &device_conf);
	if (err && err != -ENOMSG) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto out;
	}

	if (adm_ctx->minor > MINORMASK) {
		drbd_adm_msg(adm_ctx, "%s", "requested minor out of range");
		retcode = ERR_INVALID_REQUEST;
		goto out;
	}
	if (adm_ctx->volume > DRBD_VOLUME_MAX) {
		drbd_adm_msg(adm_ctx, "%s", "requested volume id out of range");
		retcode = ERR_INVALID_REQUEST;
		goto out;
	}
	if (device_conf.block_size != 512 && device_conf.block_size != 1024 &&
	    device_conf.block_size != 2048 && device_conf.block_size != 4096) {
		drbd_adm_msg(adm_ctx, "%s", "block_size not 512, 1024, 2048, or 4096");
		retcode = ERR_INVALID_REQUEST;
		goto out;
	}
	if (device_conf.discard_granularity != DRBD_DISCARD_GRANULARITY_DEF &&
	    device_conf.discard_granularity != 0 &&
	    device_conf.discard_granularity % device_conf.block_size != 0) {
		drbd_adm_msg(adm_ctx, "%s",
			"discard_granularity must be 0 or a multiple of block_size");
		retcode = ERR_INVALID_REQUEST;
		goto out;
	}

	if (adm_ctx->device)
		goto out;

	resource = adm_ctx->resource;
	mutex_lock(&resource->conf_update);
	for (;;) {
		retcode = drbd_create_device(adm_ctx, adm_ctx->minor, &device_conf, &device);
		if (retcode != ERR_NOMEM ||
		    schedule_timeout_interruptible(HZ / 10))
			break;
		/* Keep retrying until the memory allocations eventually succeed. */
	}
	if (retcode == NO_ERROR) {
		struct drbd_peer_device *peer_device;
		struct drbd_device_info info;
		unsigned int peer_devices = 0;
		enum drbd_notification_type flags;

		drbd_reconsider_queue_parameters(device, NULL);

		for_each_peer_device(peer_device, device)
			peer_devices++;

		device_to_info(&info, device);
		mutex_lock(&notification_mutex);
		flags = (peer_devices--) ? NOTIFY_CONTINUES : 0;
		notify_device_state(NULL, 0, device, &info, NOTIFY_CREATE | flags);
		for_each_peer_device(peer_device, device) {
			struct drbd_peer_device_info peer_device_info;

			peer_device_to_info(&peer_device_info, peer_device);
			flags = (peer_devices--) ? NOTIFY_CONTINUES : 0;
			notify_peer_device_state(NULL, 0, peer_device, &peer_device_info,
						 NOTIFY_CREATE | flags);
		}
		mutex_unlock(&notification_mutex);
	}
	mutex_unlock(&resource->conf_update);
out:
	adm_ctx->result = retcode;
	return 0;
}

static enum drbd_ret_code adm_del_minor(struct drbd_device *device)
{
	struct drbd_resource *resource = device->resource;
	struct drbd_peer_device *peer_device;
	enum drbd_ret_code ret;
	u64 im;

	read_lock_irq(&resource->state_rwlock);
	if (device->disk_state[NOW] == D_DISKLESS)
		ret = test_and_set_bit(UNREGISTERED, &device->flags) ? ERR_MINOR_INVALID : NO_ERROR;
	else
		ret = ERR_MINOR_CONFIGURED;
	read_unlock_irq(&resource->state_rwlock);

	if (ret != NO_ERROR)
		return ret;

	/* Fail bios waiting in inc_ap_bio(), del_gendisk() would wait for them. */
	wake_up(&device->misc_wait);

	for_each_peer_device_ref(peer_device, im, device) {
		enum drbd_state_rv rv;

		rv = stable_change_repl_state(peer_device, L_OFF,
					      CS_VERBOSE | CS_WAIT_COMPLETE, "del-minor");
		if (rv < SS_SUCCESS)
			drbd_err(peer_device,
				 "Deleting the volume with replication not stopped (%s)\n",
				 drbd_set_st_err_str(rv));
	}

	/* If drbd_ldev_destroy() is pending, wait for it to run before
	 * unregistering the device. */
	wait_event(device->misc_wait, !test_bit(GOING_DISKLESS, &device->flags));
	/*
	 * Flush the resource work queue to make sure that no more events like
	 * state change notifications for this device are queued: we want the
	 * "destroy" event to come last.
	 */
	drbd_flush_workqueue(&resource->work);

	drbd_unregister_device(device);

	mutex_lock(&notification_mutex);
	for_each_peer_device_ref(peer_device, im, device)
		notify_peer_device_state(NULL, 0, peer_device, NULL,
					 NOTIFY_DESTROY | NOTIFY_CONTINUES);
	notify_device_state(NULL, 0, device, NULL, NOTIFY_DESTROY);
	mutex_unlock(&notification_mutex);

	if (device->open_cnt == 0 && !test_and_set_bit(DESTROYING_DEV, &device->flags))
		call_rcu(&device->rcu, drbd_reclaim_device);

	return ret;
}

int drbd_adm_del_minor(struct drbd_adm_ctx *adm_ctx)
{
	enum drbd_ret_code retcode = NO_ERROR;

	if (mutex_lock_interruptible(&adm_ctx->resource->adm_mutex)) {
		retcode = ERR_INTR;
	} else {
		retcode = adm_del_minor(adm_ctx->device);
		mutex_unlock(&adm_ctx->resource->adm_mutex);
	}

	adm_ctx->result = retcode;
	return 0;
}

static int adm_del_resource(struct drbd_resource *resource)
{
	int err;

	/*
	 * Flush the resource work queue to make sure that no more events like
	 * state change notifications are queued: we want the "destroy" event
	 * to come last.
	 */
	drbd_flush_workqueue(&resource->work);

	mutex_lock(&resources_mutex);
	err = ERR_RES_NOT_KNOWN;
	if (test_bit(R_UNREGISTERED, &resource->flags))
		goto out;
	err = ERR_NET_CONFIGURED;
	if (!list_empty(&resource->connections))
		goto out;
	err = ERR_RES_IN_USE;
	if (!idr_is_empty(&resource->devices))
		goto out;

	set_bit(R_UNREGISTERED, &resource->flags);
	list_del_rcu(&resource->resources);
	drbd_debugfs_resource_cleanup(resource);
	mutex_unlock(&resources_mutex);

	drbd_free_send_oos_leftovers(resource);

	if (cancel_work_sync(&resource->empty_twopc)) {
		kref_debug_put(&resource->kref_debug, 11);
		kref_put(&resource->kref, drbd_destroy_resource);
	}
	if (cancel_work_sync(&resource->resume_twopc)) {
		kref_debug_put(&resource->kref_debug, 11);
		kref_put(&resource->kref, drbd_destroy_resource);
	}
	timer_shutdown_sync(&resource->twopc_timer);
	timer_shutdown_sync(&resource->peer_ack_timer);
	call_rcu(&resource->rcu, drbd_reclaim_resource);

	mutex_lock(&notification_mutex);
	notify_resource_state(NULL, 0, resource, NULL, NULL, NOTIFY_DESTROY);
	mutex_unlock(&notification_mutex);

	/* When the last resource was removed do an explicit synchronize RCU.
	   Without this a immediately following rmmod would fail, since the
	   resource's worker thread still has a reference count to the module. */
	if (list_empty(&drbd_resources))
		synchronize_rcu();
	return NO_ERROR;
out:
	mutex_unlock(&resources_mutex);
	return err;
}

int drbd_adm_down(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_resource *resource;
	struct drbd_connection *connection;
	struct drbd_device *device;
	int retcode; /* enum drbd_ret_code rsp. enum drbd_state_rv */
	enum drbd_ret_code ret;
	int i;
	u64 im;

	resource = adm_ctx->resource;
	if (mutex_lock_interruptible(&resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}
	set_bit(DOWN_IN_PROGRESS, &resource->flags);
	/* demote */
	retcode = drbd_set_role(resource, R_SECONDARY, 0, "down", adm_ctx);
	if (retcode < SS_SUCCESS) {
		drbd_adm_msg(adm_ctx, "%s", "failed to demote");
		goto out;
	}

	for_each_connection_ref(connection, im, resource) {
		retcode = SS_SUCCESS;
		if (connection->cstate[NOW] > C_STANDALONE)
			retcode = conn_try_disconnect(connection, 0, "down", adm_ctx);
		if (retcode >= SS_SUCCESS) {
			del_connection(connection, "down");
		} else {
			kref_debug_put(&connection->kref_debug, 13);
			kref_put(&connection->kref, drbd_destroy_connection);
			goto out;
		}
	}

	/* detach and delete minor */
	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, i) {
		kref_get(&device->kref);
		rcu_read_unlock();
		retcode = adm_detach(device, 0, 0, "down", adm_ctx);
		mutex_lock(&resource->conf_update);
		ret = adm_del_minor(device);
		mutex_unlock(&resource->conf_update);
		kref_put(&device->kref, drbd_destroy_device);
		if (retcode < SS_SUCCESS || retcode > NO_ERROR) {
			drbd_adm_msg(adm_ctx, "%s", "failed to detach");
			goto out;
		}
		if (ret != NO_ERROR) {
			/* "can not happen" */
			drbd_adm_msg(adm_ctx, "%s", "failed to delete volume");
			goto out;
		}
		rcu_read_lock();
	}
	rcu_read_unlock();

	mutex_lock(&resource->conf_update);
	retcode = adm_del_resource(resource);
	/* holding a reference to resource in adm_ctx until post_doit kfree */
	mutex_unlock(&resource->conf_update);
out:
	opener_info(adm_ctx->resource, adm_ctx, (enum drbd_state_rv)retcode);
	clear_bit(DOWN_IN_PROGRESS, &resource->flags);
	mutex_unlock(&resource->adm_mutex);
out_no_adm_mutex:
	adm_ctx->result = retcode;
	return 0;
}

int drbd_adm_del_resource(struct drbd_adm_ctx *adm_ctx)
{
	enum drbd_ret_code retcode = NO_ERROR;

	retcode = adm_del_resource(adm_ctx->resource);

	adm_ctx->result = retcode;
	return 0;
}

/*
 * Announce an event to every registered dialect. All of them describe
 * the same event, so it gets a single sequence number, drawn here.
 *
 * When a dialect is given (and then there is always an skb) this is the
 * initial state replay of drbd_dump_initial_state() instead: build the
 * message into the dump skb of that one dialect, under the sequence
 * number of the dump.
 */
int drbd_notify_resource_state(struct sk_buff *skb,
			       unsigned int seq,
			       const struct drbd_nl_dialect *dialect,
			       struct drbd_resource *resource,
			       struct drbd_resource_info *resource_info,
			       struct drbd_rename_resource_info *rename_resource_info,
			       enum drbd_notification_type type)
{
	unsigned int i;
	int err = 0;

	if (dialect)
		return dialect->notify_resource_state(skb, seq, resource, resource_info,
						      rename_resource_info, type);

	WARN_ON_ONCE(skb);
	seq = atomic_inc_return(&drbd_genl_seq);
	for (i = 0; i < drbd_nl_n_dialects; i++) {
		int e = drbd_nl_dialects[i]->notify_resource_state(NULL, seq, resource,
				resource_info, rename_resource_info, type);

		if (e && !err)
			err = e;
	}
	return err;
}

int notify_resource_state(struct sk_buff *skb,
			  unsigned int seq,
			  struct drbd_resource *resource,
			  struct drbd_resource_info *resource_info,
			  struct drbd_rename_resource_info *rename_resource_info,
			  enum drbd_notification_type type)
{
	return drbd_notify_resource_state(skb, seq, NULL, resource, resource_info,
					  rename_resource_info, type);
}

int drbd_notify_device_state(struct sk_buff *skb,
			     unsigned int seq,
			     const struct drbd_nl_dialect *dialect,
			     struct drbd_device *device,
			     struct drbd_device_info *device_info,
			     enum drbd_notification_type type)
{
	unsigned int i;
	int err = 0;

	if (dialect)
		return dialect->notify_device_state(skb, seq, device, device_info, type);

	WARN_ON_ONCE(skb);
	seq = atomic_inc_return(&drbd_genl_seq);
	for (i = 0; i < drbd_nl_n_dialects; i++) {
		int e = drbd_nl_dialects[i]->notify_device_state(NULL, seq, device,
				device_info, type);

		if (e && !err)
			err = e;
	}
	return err;
}

int notify_device_state(struct sk_buff *skb,
			unsigned int seq,
			struct drbd_device *device,
			struct drbd_device_info *device_info,
			enum drbd_notification_type type)
{
	return drbd_notify_device_state(skb, seq, NULL, device, device_info, type);
}

int drbd_notify_connection_state(struct sk_buff *skb,
				 unsigned int seq,
				 const struct drbd_nl_dialect *dialect,
				 struct drbd_connection *connection,
				 struct drbd_connection_info *connection_info,
				 enum drbd_notification_type type)
{
	unsigned int i;
	int err = 0;

	if (dialect)
		return dialect->notify_connection_state(skb, seq, connection,
							connection_info, type);

	WARN_ON_ONCE(skb);
	seq = atomic_inc_return(&drbd_genl_seq);
	for (i = 0; i < drbd_nl_n_dialects; i++) {
		int e = drbd_nl_dialects[i]->notify_connection_state(NULL, seq, connection,
				connection_info, type);

		if (e && !err)
			err = e;
	}
	return err;
}

int notify_connection_state(struct sk_buff *skb,
			    unsigned int seq,
			    struct drbd_connection *connection,
			    struct drbd_connection_info *connection_info,
			    enum drbd_notification_type type)
{
	return drbd_notify_connection_state(skb, seq, NULL, connection,
					    connection_info, type);
}

int drbd_notify_peer_device_state(struct sk_buff *skb,
				  unsigned int seq,
				  const struct drbd_nl_dialect *dialect,
				  struct drbd_peer_device *peer_device,
				  struct drbd_peer_device_info *peer_device_info,
				  enum drbd_notification_type type)
{
	unsigned int i;
	int err = 0;

	if (dialect)
		return dialect->notify_peer_device_state(skb, seq, peer_device,
							 peer_device_info, type);

	WARN_ON_ONCE(skb);
	seq = atomic_inc_return(&drbd_genl_seq);
	for (i = 0; i < drbd_nl_n_dialects; i++) {
		int e = drbd_nl_dialects[i]->notify_peer_device_state(NULL, seq, peer_device,
				peer_device_info, type);

		if (e && !err)
			err = e;
	}
	return err;
}

int notify_peer_device_state(struct sk_buff *skb,
			     unsigned int seq,
			     struct drbd_peer_device *peer_device,
			     struct drbd_peer_device_info *peer_device_info,
			     enum drbd_notification_type type)
{
	return drbd_notify_peer_device_state(skb, seq, NULL, peer_device,
					     peer_device_info, type);
}

void drbd_broadcast_peer_device_state(struct drbd_peer_device *peer_device)
{
	struct drbd_peer_device_info peer_device_info;

	mutex_lock(&notification_mutex);
	peer_device_to_info(&peer_device_info, peer_device);
	notify_peer_device_state(NULL, 0, peer_device, &peer_device_info, NOTIFY_CHANGE);
	mutex_unlock(&notification_mutex);
}

static int notify_path_state(struct drbd_connection *connection,
			     struct drbd_path *path,
			     struct drbd_nl_path_info *path_info,
			     enum drbd_notification_type type)
{
	unsigned int i, seq;
	int err = 0;

	seq = atomic_inc_return(&drbd_genl_seq);
	for (i = 0; i < drbd_nl_n_dialects; i++) {
		int e = drbd_nl_dialects[i]->notify_path_state(NULL, seq, connection, path,
				path_info, type);

		if (e && !err)
			err = e;
	}
	return err;
}

int notify_path(struct drbd_connection *connection, struct drbd_path *path, enum drbd_notification_type type)
{
	struct drbd_nl_path_info path_info;
	int err;

	path_info.path_established = test_bit(TR_ESTABLISHED, &path->flags);
	mutex_lock(&notification_mutex);
	err = notify_path_state(connection, path, &path_info, type);
	mutex_unlock(&notification_mutex);
	return err;

}

void notify_helper(enum drbd_notification_type type,
		   struct drbd_device *device, struct drbd_connection *connection,
		   const char *name, int status)
{
	unsigned int seq = atomic_inc_return(&drbd_genl_seq);
	unsigned int i;

	mutex_lock(&notification_mutex);
	for (i = 0; i < drbd_nl_n_dialects; i++)
		drbd_nl_dialects[i]->notify_helper(NULL, seq, device, connection,
						   name, status, type);
	mutex_unlock(&notification_mutex);
}

static void free_state_changes(struct list_head *list)
{
	while (!list_empty(list)) {
		struct drbd_state_change *state_change =
			list_first_entry(list, struct drbd_state_change, list);
		list_del(&state_change->list);
		forget_state_change(state_change);
	}
}

static unsigned int notifications_for_state_change(struct drbd_state_change *state_change)
{
	return 1 +
	       state_change->n_connections +
	       state_change->n_devices +
	       state_change->n_devices * state_change->n_connections +
	       state_change->n_paths;
}

static int get_initial_state(struct sk_buff *skb, struct netlink_callback *cb,
			     const struct drbd_nl_dialect *dialect, unsigned int seq)
{
	struct drbd_state_change *state_change;
	unsigned int n;
	enum drbd_notification_type flags;
	int err = 0;

	/* There is no need for taking notification_mutex here: it doesn't
	   matter if the initial state events mix with later state change
	   events; we can always tell the events apart by the NOTIFY_EXISTS
	   flag. */

again:
	state_change = (struct drbd_state_change *)cb->args[0];
	flags = 0;
	cb->args[5]--;
	if (cb->args[5] == 1) {
		err = dialect->notify_initial_state_done(skb, seq);
		goto out;
	}
	n = cb->args[4]++;
	if (cb->args[4] < cb->args[3])
		flags |= NOTIFY_CONTINUES;
	if (n < 1) {
		err = notify_resource_state_change(skb, seq, dialect, state_change,
					     NOTIFY_EXISTS | flags);
		goto next;
	}
	n--;
	if (n < state_change->n_connections) {
		err = notify_connection_state_change(skb, seq, dialect,
					       &state_change->connections[n],
					       NOTIFY_EXISTS | flags);
		goto next;
	}
	n -= state_change->n_connections;
	if (n < state_change->n_paths) {
		struct drbd_path_state *path_state = &state_change->paths[n];
		struct drbd_nl_path_info path_info;

		path_info.path_established = path_state->path_established;
		err = dialect->notify_path_state(skb, seq,
				path_state->connection,
				path_state->path,
				&path_info, NOTIFY_EXISTS | flags);
		goto next;
	}
	n -= state_change->n_paths;
	if (n < state_change->n_devices) {
		err = notify_device_state_change(skb, seq, dialect, &state_change->devices[n],
					   NOTIFY_EXISTS | flags);
		goto next;
	}
	n -= state_change->n_devices;
	if (n < state_change->n_devices * state_change->n_connections) {
		err = notify_peer_device_state_change(skb, seq, dialect,
						&state_change->peer_devices[n],
						NOTIFY_EXISTS | flags);
		goto next;
	}
	n -= state_change->n_devices * state_change->n_connections;

next:
	if (cb->args[4] == cb->args[3]) {
		struct drbd_state_change *next_state_change =
			list_entry(state_change->list.next,
				   struct drbd_state_change, list);
		cb->args[0] = (long)next_state_change;
		cb->args[3] = notifications_for_state_change(next_state_change);
		cb->args[4] = 0;
	}
	/*
	 * A dialect may have nothing to send for an object (v1 has no paths).
	 * An empty skb would end the dump before the INITIAL_STATE_DONE
	 * message, so go on to the next notification.
	 */
	if (!err && !skb->len)
		goto again;
out:
	if (err)
		return err;
	return skb->len;
}

int drbd_dump_initial_state_done(struct netlink_callback *cb)
{
	LIST_HEAD(head);

	if (cb->args[0]) {
		struct drbd_state_change *state_change =
			(struct drbd_state_change *)cb->args[0];
		cb->args[0] = 0;

		/* connect list to head */
		list_add(&head, &state_change->list);
		free_state_changes(&head);
	}
	return 0;
}

int drbd_dump_initial_state(struct sk_buff *skb, struct netlink_callback *cb,
			    const struct drbd_nl_dialect *dialect, unsigned int seq)
{
	struct drbd_resource *resource;
	LIST_HEAD(head);

	if (cb->args[5] >= 1) {
		if (cb->args[5] > 1)
			return get_initial_state(skb, cb, dialect, seq);
		return 0;
	}

	cb->args[5] = 2;  /* number of iterations */
	mutex_lock(&resources_mutex);
	for_each_resource(resource, &drbd_resources) {
		struct drbd_state_change *state_change;

		read_lock_irq(&resource->state_rwlock);
		state_change = remember_state_change(resource, GFP_ATOMIC);
		read_unlock_irq(&resource->state_rwlock);
		if (!state_change) {
			if (!list_empty(&head))
				free_state_changes(&head);
			mutex_unlock(&resources_mutex);
			return -ENOMEM;
		}
		copy_old_to_new_state_change(state_change);
		list_add_tail(&state_change->list, &head);
		cb->args[5] += notifications_for_state_change(state_change);
	}
	mutex_unlock(&resources_mutex);

	if (!list_empty(&head)) {
		struct drbd_state_change *state_change =
			list_entry(head.next, struct drbd_state_change, list);
		cb->args[0] = (long)state_change;
		cb->args[3] = notifications_for_state_change(state_change);
		list_del(&head);  /* detach list from head */
	}

	return get_initial_state(skb, cb, dialect, seq);
}

int drbd_adm_forget_peer(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_resource *resource;
	struct drbd_device *device;
	struct drbd_forget_peer_parms parms = { };
	enum drbd_ret_code retcode = NO_ERROR;
	int vnr, peer_node_id, err;

	resource = adm_ctx->resource;

	err = drbd_adm_overlay_forget_peer_parms(adm_ctx, &parms);
	if (err) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto out_no_adm_mutex;
	}

	if (mutex_lock_interruptible(&resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}

	peer_node_id = parms.forget_peer_node_id;
	if (drbd_connection_by_node_id(resource, peer_node_id)) {
		retcode = ERR_NET_CONFIGURED;
		goto out;
	}

	if (peer_node_id < 0 || peer_node_id >= DRBD_NODE_ID_MAX ||
	    peer_node_id == resource->res_opts.node_id) {
		retcode = ERR_INVALID_PEER_NODE_ID;
		goto out;
	}

	idr_for_each_entry(&resource->devices, device, vnr)
		clear_peer_slot(device, peer_node_id, 0);
out:
	mutex_unlock(&resource->adm_mutex);
out_no_adm_mutex:
	idr_for_each_entry(&resource->devices, device, vnr)
		drbd_md_sync_if_dirty(device);

	adm_ctx->result = (enum drbd_ret_code)retcode;
	return 0;

}

static enum drbd_ret_code validate_new_resource_name(const struct drbd_resource *resource, const char *new_name)
{
	enum drbd_ret_code retcode = drbd_check_name_str(new_name, drbd_strict_names);

	if (retcode == NO_ERROR) {
		struct drbd_resource *next_resource;

		rcu_read_lock();
		for_each_resource_rcu(next_resource, &drbd_resources) {
			if (strcmp(next_resource->name, new_name) == 0) {
				retcode = ERR_ALREADY_EXISTS;
				break;
			}
		}
		rcu_read_unlock();
	}
	return retcode;
}

int drbd_adm_rename_resource(struct drbd_adm_ctx *adm_ctx)
{
	struct drbd_resource *resource;
	struct drbd_connection *connection;
	struct drbd_device *device;
	struct drbd_rename_resource_info rename_resource_info;
	struct drbd_rename_resource_parms parms = { };
	char *old_res_name, *new_res_name;
	enum drbd_ret_code retcode = NO_ERROR;
	enum drbd_ret_code validate_err;
	int err;
	int vnr;

	resource = adm_ctx->resource;

	/*
	 * adm_mutex keeps new-connection and del-connection out, so that
	 * every connection that may still log gets the new log_prefix.
	 * It nests outside of resources_mutex.
	 */
	if (mutex_lock_interruptible(&resource->adm_mutex)) {
		retcode = ERR_INTR;
		goto out_no_adm_mutex;
	}
	mutex_lock(&resources_mutex);

	if (test_bit(R_UNREGISTERED, &resource->flags)) {
		retcode = ERR_RES_NOT_KNOWN;
		goto out;
	}

	err = drbd_adm_overlay_rename_resource_parms(adm_ctx, &parms);
	if (err) {
		retcode = ERR_MANDATORY_TAG;
		drbd_adm_msg_overlay_error(adm_ctx, err);
		goto out;
	}

	validate_err = validate_new_resource_name(resource, parms.new_resource_name);
	if (validate_err != NO_ERROR) {
		if (validate_err == ERR_ALREADY_EXISTS) {
			drbd_adm_msg(adm_ctx,
				"Cannot rename to %s: a resource with that name already exists\n",
				 parms.new_resource_name);
		} else {
			drbd_msg_put_name_error(adm_ctx, validate_err);
		}
		retcode = validate_err;
		goto out;
	}

	drbd_info(resource, "Renaming to %s\n", parms.new_resource_name);

	strscpy(rename_resource_info.res_new_name, parms.new_resource_name, sizeof(rename_resource_info.res_new_name));
	rename_resource_info.res_new_name_len = min(strlen(parms.new_resource_name), sizeof(rename_resource_info.res_new_name));

	mutex_lock(&notification_mutex);
	notify_resource_state(NULL, 0, resource, NULL, &rename_resource_info, NOTIFY_RENAME);
	mutex_unlock(&notification_mutex);

	new_res_name = kstrdup(parms.new_resource_name, GFP_KERNEL);
	if (!new_res_name) {
		retcode = ERR_NOMEM;
		goto out;
	}
	old_res_name = resource->name;
	resource->name = new_res_name;
	/* tr_printk() prints transport->log_prefix, a copy of the name pointer */
	for_each_connection(connection, resource)
		connection->transport.log_prefix = new_res_name;
	kvfree_rcu_mightsleep(old_res_name);

	drbd_debugfs_resource_rename(resource, new_res_name);

	idr_for_each_entry(&resource->devices, device, vnr) {
		kobject_uevent(&disk_to_dev(device->vdisk)->kobj, KOBJ_CHANGE);
	}

out:
	mutex_unlock(&resources_mutex);
	mutex_unlock(&resource->adm_mutex);
out_no_adm_mutex:
	adm_ctx->result = retcode;
	return 0;
}
