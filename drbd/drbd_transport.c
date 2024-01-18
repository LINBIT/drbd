// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2014, LINBIT HA-Solutions GmbH.
 */

#define pr_fmt(fmt)	KBUILD_MODNAME ": " fmt

#include <linux/spinlock.h>
#include <linux/module.h>
#include <net/ipv6.h>
#include "drbd_transport.h"
#include "drbd_int.h"

static LIST_HEAD(transport_classes);
static struct rw_semaphore transport_classes_lock;

void init_transport(void)
{
	init_rwsem(&transport_classes_lock);
}

static struct drbd_transport_class *__find_transport_class(const char *transport_name)
{
	struct drbd_transport_class *transport_class;

	list_for_each_entry(transport_class, &transport_classes, list)
		if (!strcmp(transport_class->name, transport_name))
			return transport_class;

	return NULL;
}

/* A built-in transport has no struct module: THIS_MODULE is NULL. */
static const char *transport_class_version(const struct drbd_transport_class *tc)
{
	return tc->module && tc->module->version ? tc->module->version : "N/A";
}

int drbd_register_transport_class(struct drbd_transport_class *transport_class, int version,
				  int drbd_transport_size)
{
	int rv = 0;

	if (version != DRBD_TRANSPORT_API_VERSION) {
		pr_err("DRBD_TRANSPORT_API_VERSION not compatible\n");
		return -EINVAL;
	}

	if (drbd_transport_size != sizeof(struct drbd_transport)) {
		pr_err("sizeof(drbd_transport) not compatible\n");
		return -EINVAL;
	}

	down_write(&transport_classes_lock);
	if (__find_transport_class(transport_class->name)) {
		pr_err("transport class '%s' already registered\n", transport_class->name);
		rv = -EEXIST;
	} else {
		list_add_tail(&transport_class->list, &transport_classes);
		pr_info("registered transport class '%s' (version:%s)\n",
			transport_class->name,
			transport_class_version(transport_class));
	}
	up_write(&transport_classes_lock);
	return rv;
}

void drbd_unregister_transport_class(struct drbd_transport_class *transport_class)
{
	down_write(&transport_classes_lock);
	if (!__find_transport_class(transport_class->name)) {
		pr_crit("unregistering unknown transport class '%s'\n",
			transport_class->name);
		BUG();
	}
	list_del_init(&transport_class->list);
	pr_info("unregistered transport class '%s'\n", transport_class->name);
	up_write(&transport_classes_lock);
}

static struct drbd_transport_class *get_transport_class(const char *name)
{
	struct drbd_transport_class *tc;

	down_read(&transport_classes_lock);
	tc = __find_transport_class(name);
	if (tc && !try_module_get(tc->module))
		tc = NULL;
	up_read(&transport_classes_lock);
	return tc;
}

struct drbd_transport_class *drbd_get_transport_class(const char *name)
{
	struct drbd_transport_class *tc = get_transport_class(name);

	if (!tc) {
		request_module("drbd_transport_%s", name);
		tc = get_transport_class(name);
	}

	return tc;
}

void drbd_put_transport_class(struct drbd_transport_class *tc)
{
	/* convenient in the error cleanup path */
	if (!tc)
		return;
	down_read(&transport_classes_lock);
	module_put(tc->module);
	up_read(&transport_classes_lock);
}

void drbd_print_transports_loaded(struct seq_file *seq)
{
	struct drbd_transport_class *tc;

	down_read(&transport_classes_lock);

	seq_puts(seq, "Transports (api:" __stringify(DRBD_TRANSPORT_API_VERSION) "):");
	list_for_each_entry(tc, &transport_classes, list) {
		seq_printf(seq, " %s (%s)", tc->name, transport_class_version(tc));
	}
	seq_putc(seq, '\n');

	up_read(&transport_classes_lock);
}

static bool addr_equal(const struct sockaddr_storage *addr1, const struct sockaddr_storage *addr2)
{
	if (addr1->ss_family != addr2->ss_family)
		return false;

	if (addr1->ss_family == AF_INET6) {
		const struct sockaddr_in6 *v6a1 = (const struct sockaddr_in6 *)addr1;
		const struct sockaddr_in6 *v6a2 = (const struct sockaddr_in6 *)addr2;

		if (!ipv6_addr_equal(&v6a1->sin6_addr, &v6a2->sin6_addr))
			return false;
		else if (ipv6_addr_type(&v6a1->sin6_addr) & IPV6_ADDR_LINKLOCAL)
			return v6a1->sin6_scope_id == v6a2->sin6_scope_id;
		return true;
	} else /* AF_INET, AF_SSOCKS, AF_SDP */ {
		const struct sockaddr_in *v4a1 = (const struct sockaddr_in *)addr1;
		const struct sockaddr_in *v4a2 = (const struct sockaddr_in *)addr2;

		return v4a1->sin_addr.s_addr == v4a2->sin_addr.s_addr;
	}
}

static bool addr_and_port_equal(const struct sockaddr_storage *addr1, const struct sockaddr_storage *addr2)
{
	if (!addr_equal(addr1, addr2))
		return false;

	if (addr1->ss_family == AF_INET6) {
		const struct sockaddr_in6 *v6a1 = (const struct sockaddr_in6 *)addr1;
		const struct sockaddr_in6 *v6a2 = (const struct sockaddr_in6 *)addr2;

		return v6a1->sin6_port == v6a2->sin6_port;
	} else /* AF_INET, AF_SSOCKS, AF_SDP */ {
		const struct sockaddr_in *v4a1 = (const struct sockaddr_in *)addr1;
		const struct sockaddr_in *v4a2 = (const struct sockaddr_in *)addr2;

		return v4a1->sin_port == v4a2->sin_port;
	}

	return false;
}

static struct drbd_listener *find_listener(struct drbd_connection *connection,
					   const struct sockaddr_storage *addr)
{
	struct drbd_resource *resource = connection->resource;
	struct drbd_listener *listener;

	list_for_each_entry(listener, &resource->listeners, list) {
		if (addr_and_port_equal(&listener->listen_addr, addr)) {
			if (kref_get_unless_zero(&listener->kref))
				return listener;
		}
	}
	return NULL;
}

int drbd_get_listener(struct drbd_path *path)
{
	struct drbd_transport *transport = path->transport;
	struct drbd_connection *connection =
		container_of(transport, struct drbd_connection, transport);
	struct sockaddr *addr = (struct sockaddr *)&path->my_addr;
	struct drbd_resource *resource = connection->resource;
	struct drbd_transport_class *tc = transport->class;
	struct drbd_listener *listener;
	bool needs_init = false;
	int err;

	spin_lock_bh(&resource->listeners_lock);
	listener = find_listener(connection, (struct sockaddr_storage *)addr);
	if (!listener) {
		listener = kzalloc(tc->listener_instance_size, GFP_ATOMIC);
		if (!listener) {
			spin_unlock_bh(&resource->listeners_lock);
			return -ENOMEM;
		}
		kref_init(&listener->kref);
		INIT_LIST_HEAD(&listener->waiters);
		listener->resource = resource;
		listener->pending_accepts = 0;
		spin_lock_init(&listener->waiters_lock);
		init_completion(&listener->ready);
		listener->listen_addr = *(struct sockaddr_storage *)addr;
		listener->transport_class = NULL;

		list_add(&listener->list, &resource->listeners);
		needs_init = true;
	}
	spin_unlock_bh(&resource->listeners_lock);

	if (needs_init) {
		if (try_module_get(tc->module)) {
			listener->transport_class = tc;
			err = tc->ops.init_listener(transport, addr, path->net, listener);
		} else {
			err = -ENODEV;
		}
		listener->err = err;
		complete_all(&listener->ready);
	} else {
		wait_for_completion(&listener->ready);
		err = listener->err;
	}

	if (err) {
		kref_put(&listener->kref, drbd_listener_destroy);
		return err;
	}

	spin_lock_bh(&listener->waiters_lock);
	kref_get(&path->kref);
	list_add(&path->listener_link, &listener->waiters);
	path->listener = listener;
	spin_unlock_bh(&listener->waiters_lock);
	/* After exposing the listener on a path, drbd_put_listenr() can destroy it. */

	return 0;
}

void drbd_listener_destroy(struct kref *kref)
{
	struct drbd_listener *listener = container_of(kref, struct drbd_listener, kref);
	struct drbd_transport_class *tc = listener->transport_class;
	struct drbd_resource *resource = listener->resource;

	spin_lock_bh(&resource->listeners_lock);
	list_del(&listener->list);
	spin_unlock_bh(&resource->listeners_lock);

	if (tc) {
		tc->ops.release_listener(listener);
		module_put(tc->module);
	}
	kfree(listener);
}

void drbd_put_listener(struct drbd_path *path)
{
	struct drbd_listener *listener;

	listener = xchg(&path->listener, NULL);
	if (!listener)
		return;

	spin_lock_bh(&listener->waiters_lock);
	list_del(&path->listener_link);
	kref_put(&path->kref, drbd_destroy_path);
	spin_unlock_bh(&listener->waiters_lock);
	kref_put(&listener->kref, drbd_listener_destroy);
}

/**
 * drbd_listener_try_get_ref() - Acquire a reference to path->listener.
 * @path: The path whose listener should be pinned.
 *
 * Necessary to protect from a concurrently running del-path.
 */
struct drbd_listener *drbd_listener_try_get_ref(struct drbd_path *path)
{
	struct drbd_connection *connection =
		container_of(path->transport, struct drbd_connection, transport);
	struct drbd_resource *resource = connection->resource;
	struct drbd_listener *listener;

	spin_lock_bh(&resource->listeners_lock);
	listener = READ_ONCE(path->listener);
	if (!listener || !kref_get_unless_zero(&listener->kref))
		listener = NULL;
	spin_unlock_bh(&resource->listeners_lock);
	return listener;
}

struct drbd_path *drbd_find_path_by_addr(struct drbd_listener *listener, struct sockaddr_storage *addr)
{
	struct drbd_path *path;

	list_for_each_entry(path, &listener->waiters, listener_link) {
		if (addr_equal(&path->peer_addr, addr))
			return path;
	}

	return NULL;
}

/* An incoming connection is routed by matching the listener (my_addr and
 * my_port) and then the peer IP. Two paths that agree on all three are
 * therefore indistinguishable to the receiver.
 */
bool drbd_path_conflicts_by_listener(struct drbd_path *existing,
				     struct drbd_path *candidate)
{
	return addr_and_port_equal(&existing->my_addr, &candidate->my_addr) &&
	       addr_equal(&existing->peer_addr, &candidate->peer_addr);
}

/**
 * drbd_stream_send_timed_out() - Tells transport if the connection should stay alive
 * @transport:	DRBD transport to operate on.
 * @stream:     DATA_STREAM or CONTROL_STREAM
 *
 * When it returns true, the transport should return -EAGAIN to its caller of the
 * send function. When it returns false the transport should keep on trying to
 * get the packet through.
 */
bool drbd_stream_send_timed_out(struct drbd_transport *transport, enum drbd_stream stream)
{
	struct drbd_connection *connection =
		container_of(transport, struct drbd_connection, transport);
	bool drop_it;

	drop_it = stream == CONTROL_STREAM || connection->cstate[NOW] < C_CONNECTED;

	if (drop_it)
		return true;

	if (connection->transport.ko_count == 0) {
		drbd_err(connection, "[%s/%d] sending time expired, pinging peer\n",
			 current->comm, current->pid);
		drbd_queue_ping(connection);
		return false;
	}

	drop_it = !--connection->transport.ko_count;
	if (!drop_it) {
		drbd_err(connection, "[%s/%d] sending time expired, ko = %u\n",
			 current->comm, current->pid, connection->transport.ko_count);
		drbd_queue_ping(connection);
	}

	return drop_it;
}

bool drbd_should_abort_listening(struct drbd_transport *transport)
{
	struct drbd_connection *connection =
		container_of(transport, struct drbd_connection, transport);
	bool abort = false;

	if (connection->cstate[NOW] <= C_DISCONNECTING)
		abort = true;
	if (signal_pending(current)) {
		flush_signals(current);
		smp_rmb();
		if (get_t_state(&connection->receiver) == EXITING)
			abort = true;
	}

	return abort;
}

/* Called by a transport if a path was established / disconnected */
void drbd_path_event(struct drbd_transport *transport, struct drbd_path *path)
{
	struct drbd_connection *connection =
		container_of(transport, struct drbd_connection, transport);

	notify_path(connection, path, NOTIFY_CHANGE);
}

struct drbd_path *__drbd_next_path_ref(struct drbd_path *drbd_path,
					      struct drbd_transport *transport)
{
	rcu_read_lock();
	if (!drbd_path) {
		drbd_path = list_first_or_null_rcu(&transport->paths, struct drbd_path, list);
	} else {
		struct list_head *pos;
		bool in_list;

		pos = list_next_rcu(&drbd_path->list);
		/* Ensure list head is read before flag. */
		smp_rmb();
		in_list = !test_bit(TR_UNREGISTERED, &drbd_path->flags);
		kref_put(&drbd_path->kref, drbd_destroy_path);

		if (pos == &transport->paths) {
			drbd_path = NULL;
		} else if (in_list) {
			drbd_path = list_entry_rcu(pos, struct drbd_path, list);
		} else {
			/* No longer on the list, element might be freed, restart from the start */
			drbd_path = list_first_or_null_rcu(&transport->paths,
					struct drbd_path, list);
		}
	}
	if (drbd_path)
		kref_get(&drbd_path->kref);
	rcu_read_unlock();

	return drbd_path;
}

static struct bio *drbd_bio_alloc_next(struct bio *bio)
{
	return bio_alloc_bioset(bio->bi_bdev, bio->bi_max_vecs, bio->bi_opf, GFP_NOIO,
				bio->bi_pool);
}

int drbd_bio_add_page(struct drbd_transport *transport, struct bio_list *bios,
		      struct page *page, unsigned int len, unsigned int offset)
{
	struct bio *bio = bios->tail;
	struct bio *new_bio;
	int r;

	r = bio_add_page(bio, page, len, offset);
	if (r)
		return r;

	new_bio = drbd_bio_alloc_next(bio);
	if (!new_bio)
		return -ENOMEM;

	bio_list_add(bios, new_bio);
	r = bio_add_page(new_bio, page, len, offset);
	if (r)
		return r;

	return -ENOENT;
}

/* The coarsest queue dma_alignment (as a byte count) among the resource's
 * attached backing devices; 0 if none is attached. Received payload submitted
 * to any of them must honour it, see set_rx_alignment.
 */
static unsigned int drbd_resource_rx_alignment(struct drbd_resource *resource)
{
	struct drbd_device *device;
	unsigned int align = 0;
	int vnr;

	rcu_read_lock();
	idr_for_each_entry(&resource->devices, device, vnr) {
		if (!get_ldev_if_state(device, D_ATTACHING))
			continue;
		if (device->ldev) {
			struct request_queue *q = bdev_get_queue(device->ldev->backing_bdev);

			align = max_t(unsigned int, align, queue_dma_alignment(q) + 1);
		}
		put_ldev(device);
	}
	rcu_read_unlock();

	return align;
}

void drbd_connection_update_rx_alignment(struct drbd_resource *resource,
					 struct drbd_connection *connection)
{
	struct drbd_transport_ops *tr_ops = &connection->transport.class->ops;

	if (tr_ops->set_rx_alignment)
		tr_ops->set_rx_alignment(&connection->transport,
					 drbd_resource_rx_alignment(resource));
}

void drbd_resource_update_rx_alignment(struct drbd_resource *resource)
{
	struct drbd_connection *connection;

	rcu_read_lock();
	for_each_connection_rcu(connection, resource)
		drbd_connection_update_rx_alignment(resource, connection);
	rcu_read_unlock();
}

/* Like drbd_bio_add_page(), but never merges into the tail bvec: the range
 * becomes a bvec of its own, even if it is physically contiguous with the
 * previous one. For a transport whose received chunks may share a page (the
 * chunk boundary falls mid-page), one bvec then owns exactly one page
 * reference per page it touches, which is what drbd_peer_req_strip_bio()
 * releases.
 */
int drbd_bio_add_page_nomerge(struct drbd_transport *transport, struct bio_list *bios,
			      struct page *page, unsigned int len, unsigned int offset)
{
	struct bio *bio = bios->tail;

	if (bio->bi_vcnt >= bio->bi_max_vecs || bio->bi_iter.bi_size > UINT_MAX - len) {
		struct bio *new_bio = drbd_bio_alloc_next(bio);

		if (!new_bio)
			return -ENOMEM;
		bio_list_add(bios, new_bio);
		bio = new_bio;
	}
	__bio_add_page(bio, page, len, offset);
	return len;
}

void drbd_transport_lock(struct drbd_transport *transport)
{
	struct drbd_connection *connection =
		container_of(transport, struct drbd_connection, transport);

	mutex_lock(&connection->mutex[DATA_STREAM]);
	mutex_lock(&connection->mutex[CONTROL_STREAM]);
}
EXPORT_SYMBOL_GPL(drbd_transport_lock);

void drbd_transport_unlock(struct drbd_transport *transport)
{
	struct drbd_connection *connection =
		container_of(transport, struct drbd_connection, transport);

	mutex_unlock(&connection->mutex[CONTROL_STREAM]);
	mutex_unlock(&connection->mutex[DATA_STREAM]);
}
EXPORT_SYMBOL_GPL(drbd_transport_unlock);

/* Network transport abstractions */
EXPORT_SYMBOL_GPL(drbd_register_transport_class);
EXPORT_SYMBOL_GPL(drbd_unregister_transport_class);
EXPORT_SYMBOL_GPL(drbd_get_listener);
EXPORT_SYMBOL_GPL(drbd_put_listener);
EXPORT_SYMBOL_GPL(drbd_listener_try_get_ref);
EXPORT_SYMBOL_GPL(drbd_find_path_by_addr);
EXPORT_SYMBOL_GPL(drbd_stream_send_timed_out);
EXPORT_SYMBOL_GPL(drbd_should_abort_listening);
EXPORT_SYMBOL_GPL(drbd_path_event);
EXPORT_SYMBOL_GPL(drbd_listener_destroy);
EXPORT_SYMBOL_GPL(__drbd_next_path_ref);
EXPORT_SYMBOL_GPL(drbd_bio_add_page);
EXPORT_SYMBOL_GPL(drbd_bio_add_page_nomerge);
