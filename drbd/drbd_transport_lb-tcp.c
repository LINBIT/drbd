// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2023, LINBIT HA-Solutions GmbH.
 */

#include <linux/module.h>
#include <linux/errno.h>
#include <linux/socket.h>
#include <linux/pkt_sched.h>
#include <linux/sched/signal.h>
#include <linux/net.h>
#include <linux/skbuff.h>
#include <linux/tcp.h>
#include <linux/highmem.h>
#include <linux/bio.h>
#include <linux/drbd.h>
#include <linux/drbd_nl_types.h>
#include <linux/drbd_config.h>
#include <net/tcp.h>
#include "drbd_protocol.h"
#include "drbd_transport.h"


MODULE_AUTHOR("Philipp Reisner <philipp.reisner@linbit.com>");
MODULE_AUTHOR("Lars Ellenberg <lars.ellenberg@linbit.com>");
MODULE_AUTHOR("Roland Kammerer <roland.kammerer@linbit.com>");
MODULE_DESCRIPTION("Load balancing TCP transport layer for DRBD");
MODULE_LICENSE("GPL");
MODULE_VERSION(REL_VERSION);

/* TCP keepalive has proven to be vital in many deployment scenarios.
 * Without keepalive, after a device has seen a sufficiently long period of
 * idle time, packets on our "bulk data" socket may be dropped because an
 * overly "smart" network infrastructure decided that TCP session was stale.
 * Note that we don't try to use this to detect "broken" tcp sessions here,
 * these will still be handled by the DRBD effective network timeout via
 * timeout / ko-count settings.
 * We use this to try to keep "idle" TCP sessions "alive".
 * Default to send a probe every 23 seconds.
 */
#define DRBD_KEEP_IDLE	23
#define DRBD_KEEP_INTVL 23
#define DRBD_KEEP_CNT	9
static unsigned int drbd_keepcnt = DRBD_KEEP_CNT;
module_param_named(keepcnt, drbd_keepcnt, uint, 0664);
MODULE_PARM_DESC(keepcnt, "see tcp(7) tcp_keepalive_probes; set TCP_KEEPCNT for data sockets; default: 9");
static unsigned int drbd_keepidle = DRBD_KEEP_IDLE;
module_param_named(keepidle, drbd_keepidle, uint, 0664);
MODULE_PARM_DESC(keepidle, "see tcp(7) tcp_keepalive_time; set TCP_KEEPIDLE for data sockets; default: 23s");
static unsigned int drbd_keepintvl = DRBD_KEEP_INTVL;
module_param_named(keepintvl, drbd_keepintvl, uint, 0664);
MODULE_PARM_DESC(keepintvl, "see tcp(7) tcp_keepalive_intvl; set TCP_KEEPINTVL for data sockets; default: 23s");

#define DTL_CONNECTING 1
#define DTL_LOAD_BALANCE 2

struct dtl_flow;

struct dtl_header {
	__be32 sequence;
	__be32 bytes;
} __packed;

struct buffer {
	void *base;
	void *pos;
};

struct dtl_stream {
	unsigned int send_sequence;
	struct dtl_flow *recv_flow;
	unsigned int recv_sequence;
	long rcvtimeo;
};

struct dtl_transport {
	struct drbd_transport transport; /* Must be first! */
	spinlock_t control_recv_lock;
	unsigned long flags;
	struct timer_list control_timer;
	struct delayed_work connect_work;
	struct work_struct notify_work;
	wait_queue_head_t data_ready;
	wait_queue_head_t write_space;
	wait_queue_head_t flow_users_gone;
	/* Guards which socket each flow publishes, so that dtl_socket_free()'s
	 * drain cannot meet a socket somebody else published.
	 */
	struct mutex sockets_mutex;
	struct dtl_stream streams[2];
	struct buffer rbuf;
	atomic_t connected_paths;
	/* control_is_server of the path that brought connected_paths to 1 */
	bool first_control_is_server;
	wait_queue_head_t connected_paths_change;
	int err;
	/* The connect worker connects the paths one after another, so at most one
	 * socket is waiting for its connect at a time.
	 */
	wait_queue_head_t connect_wait;
	void (*connecting_sk_state_change)(struct sock *sk);
};

struct dtl_listener {
	struct drbd_listener listener;

	struct work_struct accept_work;
	void (*original_sk_state_change)(struct sock *sk);
	struct socket *s_listen;
};

struct dtl_flow {
	struct socket *sock;
	/* One reference while ->sock is published, plus one per thread inside
	 * an operation on it.  dtl_socket_free() drops the publisher's one and
	 * waits for the rest before it releases the socket.
	 */
	atomic_t users;
	unsigned int recv_sequence;
	int recv_bytes; /* The number of bytes to receive before the next dtl_header */
	struct {
		union {
			struct dtl_header header;
			u8 bytes[8];
		};
		int avail;
	} control_reassemble;

	void (*original_sk_state_change)(struct sock *sk);
	void (*original_sk_data_ready)(struct sock *sk);
	void (*original_sk_write_space)(struct sock *sk);

	enum drbd_stream stream_nr;
};

enum dtl_path_flags {
	DTL_ACTIVE_SHUT_DOWN,
	DTL_PASSIVE_SHUT_DOWN_DATA,
	DTL_PASSIVE_SHUT_DOWN_CONTROL,
	DTL_REESTABLISH_PATH,
	DTL_NOTIFY_PENDING,
};

struct dtl_path {
	struct drbd_path path;
	struct dtl_flow flow[2];
	unsigned long flags;
	bool control_is_server;	/* this node accepted the control socket */
};

static int dtl_init(struct drbd_transport *transport);
static void dtl_free(struct drbd_transport *transport, enum drbd_tr_free_op free_op);
static void dtl_socket_free(struct drbd_transport *transport, struct dtl_flow *flow);
static int dtl_prepare_connect(struct drbd_transport *transport);
static int dtl_connect(struct drbd_transport *transport);
static void dtl_finish_connect(struct drbd_transport *transport);
static int dtl_recv(struct drbd_transport *transport, enum drbd_stream stream, void **buf,
		    size_t size, int flags);
static int dtl_recv_bio(struct drbd_transport *transport, struct bio_list *bios, size_t size,
			unsigned int *misalign_bits);
static void dtl_stats(struct drbd_transport *transport, struct drbd_transport_stats *stats);
static int dtl_net_conf_change(struct drbd_transport *transport,
			       struct drbd_net_conf *new_net_conf);
static void dtl_set_rcvtimeo(struct drbd_transport *transport, enum drbd_stream stream,
			     long timeout);
static long dtl_get_rcvtimeo(struct drbd_transport *transport, enum drbd_stream stream);
static int dtl_send_page(struct drbd_transport *transport, enum drbd_stream, struct page *page,
		int offset, size_t size, unsigned int msg_flags);
static int dtl_send_bio(struct drbd_transport *, struct bio *bio, unsigned int msg_flags);
static bool dtl_stream_ok(struct drbd_transport *transport, enum drbd_stream stream);
static bool dtl_hint(struct drbd_transport *transport, enum drbd_stream stream,
		     enum drbd_tr_hints hint);
static void dtl_debugfs_show(struct drbd_transport *transport, struct seq_file *m);
static int dtl_add_path(struct drbd_path *path);
static bool dtl_may_remove_path(struct drbd_path *);
static void dtl_remove_path(struct drbd_path *);
static void dtl_control_timer_fn(struct timer_list *t);
static void dtl_write_space(struct sock *sk);
static void dtl_connect_work_fn(struct work_struct *work);
static void dtl_notify_work_fn(struct work_struct *work);
static void dtl_accept_work_fn(struct work_struct *work);
static int dtl_set_active(struct drbd_transport *transport, bool active);
static int dtl_path_adjust_listener(struct dtl_path *path, bool active);
static int dtl_init_listener(struct drbd_transport *transport, const struct sockaddr *addr,
			     struct net *net, struct drbd_listener *drbd_listener);
static void dtl_destroy_listener(struct drbd_listener *generic_listener);
static void dtl_set_socket_callbacks(struct dtl_transport *dtl_transport, struct dtl_flow *flow);
static void dtl_state_change(struct sock *sk);


static struct drbd_transport_class dtl_transport_class = {
	.name = "lb-tcp",
	.instance_size = sizeof(struct dtl_transport),
	.path_instance_size = sizeof(struct dtl_path),
	.listener_instance_size = sizeof(struct dtl_listener),
	.drain_before_close = true,
	.ops = (struct drbd_transport_ops) {
		.init = dtl_init,
		.free = dtl_free,
		.init_listener = dtl_init_listener,
		.release_listener = dtl_destroy_listener,
		.prepare_connect = dtl_prepare_connect,
		.connect = dtl_connect,
		.finish_connect = dtl_finish_connect,
		.recv = dtl_recv,
		.recv_bio = dtl_recv_bio,
		.stats = dtl_stats,
		.net_conf_change = dtl_net_conf_change,
		.set_rcvtimeo = dtl_set_rcvtimeo,
		.get_rcvtimeo = dtl_get_rcvtimeo,
		.send_page = dtl_send_page,
		.send_bio = dtl_send_bio,
		.stream_ok = dtl_stream_ok,
		.hint = dtl_hint,
		.debugfs_show = dtl_debugfs_show,
		.add_path = dtl_add_path,
		.may_remove_path = dtl_may_remove_path,
		.remove_path = dtl_remove_path,
	},
	.module = THIS_MODULE,
	.list = LIST_HEAD_INIT(dtl_transport_class.list),
};

static int dtl_init(struct drbd_transport *transport)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);

	spin_lock_init(&dtl_transport->control_recv_lock);
	mutex_init(&dtl_transport->sockets_mutex);

	dtl_transport->transport.class = &dtl_transport_class;
	timer_setup(&dtl_transport->control_timer, dtl_control_timer_fn, 0);

	init_waitqueue_head(&dtl_transport->data_ready);
	init_waitqueue_head(&dtl_transport->write_space);
	init_waitqueue_head(&dtl_transport->flow_users_gone);
	INIT_DELAYED_WORK(&dtl_transport->connect_work, dtl_connect_work_fn);
	INIT_WORK(&dtl_transport->notify_work, dtl_notify_work_fn);
	atomic_set(&dtl_transport->connected_paths, 0);
	dtl_transport->flags = 0;
	init_waitqueue_head(&dtl_transport->connected_paths_change);
	init_waitqueue_head(&dtl_transport->connect_wait);

	dtl_transport->rbuf.base = (void *)__get_free_page(GFP_KERNEL);
	dtl_transport->rbuf.pos = dtl_transport->rbuf.base;
	if (!dtl_transport->rbuf.base)
		return -ENOMEM;

	return 0;
}


static void dtl_free(struct drbd_transport *transport, enum drbd_tr_free_op free_op)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct drbd_path *drbd_path;
	/* free the socket specific stuff, mutexes are handled by caller */

	dtl_set_active(transport, false);
	list_for_each_entry(drbd_path, &transport->paths, list) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		bool was_established = test_and_clear_bit(TR_ESTABLISHED, &drbd_path->flags);

		/* A FIN the peer sent while we closed this connection must not
		 * outlive it: the next connection would not send on the path.
		 */
		clear_bit(DTL_PASSIVE_SHUT_DOWN_DATA, &path->flags);
		clear_bit(DTL_PASSIVE_SHUT_DOWN_CONTROL, &path->flags);
		clear_bit(DTL_REESTABLISH_PATH, &path->flags);

		if (free_op == CLOSE_CONNECTION && was_established)
			drbd_path_event(transport, drbd_path);
	}

	timer_delete_sync(&dtl_transport->control_timer);
	cancel_delayed_work_sync(&dtl_transport->connect_work);
	cancel_work_sync(&dtl_transport->notify_work);

	if (free_op == DESTROY_TRANSPORT) {
		free_page((unsigned long)dtl_transport->rbuf.base);
		dtl_transport->rbuf.base = NULL;
	}
}

static void dtl_flow_put_sock(struct dtl_transport *dtl_transport, struct dtl_flow *flow)
{
	if (atomic_dec_and_test(&flow->users))
		wake_up(&dtl_transport->flow_users_gone);
}

/**
 * dtl_flow_get_sock() - Take a reference on the socket a flow publishes
 * @dtl_transport:	DRBD lb-tcp transport.
 * @flow:		the flow.
 *
 * Returns the socket, or NULL once dtl_socket_free() has unpublished it.  The
 * socket stays allocated until the caller calls dtl_flow_put_sock().
 */
static struct socket *dtl_flow_get_sock(struct dtl_transport *dtl_transport,
					struct dtl_flow *flow)
{
	struct socket *sock;

	if (!atomic_inc_not_zero(&flow->users))
		return NULL;

	/* dtl_socket_free() clears ->sock before it drops the publisher's
	 * reference, so a NULL here means the drain has begun.  The acquire
	 * pairs with the release in dtl_setup_socket().
	 */
	sock = smp_load_acquire(&flow->sock);
	if (!sock) {
		dtl_flow_put_sock(dtl_transport, flow);
		return NULL;
	}

	return sock;
}

/* The caller holds @sock: either as a user of @flow, or because the socket is
 * not published in a flow yet.
 */
static int _dtl_send(struct dtl_transport *dtl_transport, struct dtl_flow *flow,
		      struct socket *sock, void *buf, size_t size, unsigned int msg_flags)
{
	struct kvec iov;
	struct msghdr msg;
	int rv, sent = 0;

	iov.iov_base = buf;
	iov.iov_len  = size;

	msg.msg_name       = NULL;
	msg.msg_namelen    = 0;
	msg.msg_control    = NULL;
	msg.msg_controllen = 0;
	msg.msg_flags      = msg_flags | MSG_NOSIGNAL;

	do {
		rv = kernel_sendmsg(sock, &msg, &iov, 1, iov.iov_len);
		if (rv == -EAGAIN) {
			struct drbd_transport *transport = &dtl_transport->transport;

			if (drbd_stream_send_timed_out(transport, flow->stream_nr))
				break;
			continue;
		}
		if (rv < 0)
			break;
		sent += rv;
		iov.iov_base += rv;
		iov.iov_len  -= rv;
	} while (sent < size);

	if (rv <= 0)
		return rv;

	return sent;
}

static int dtl_recv_short(struct socket *sock, void *buf, size_t size, int flags)
{
	struct kvec iov = {
		.iov_base = buf,
		.iov_len = size,
	};
	struct msghdr msg = {
		.msg_flags = (flags ? flags : MSG_WAITALL | MSG_NOSIGNAL)
	};

	return kernel_recvmsg(sock, &msg, &iov, 1, size, msg.msg_flags);
}

static int dtl_flow_recv(struct dtl_transport *dtl_transport, struct dtl_flow *flow,
			 void *buf, size_t size, int flags)
{
	struct socket *sock = dtl_flow_get_sock(dtl_transport, flow);
	int err;

	if (!sock)
		return -ECONNRESET;

	err = dtl_recv_short(sock, buf, size, flags);
	dtl_flow_put_sock(dtl_transport, flow);

	return err;
}

static void dtl_data_ready(struct sock *sk)
{
	struct dtl_flow *flow = sk->sk_user_data;
	struct dtl_path *path = container_of(flow, struct dtl_path, flow[flow->stream_nr]);
	struct dtl_transport *dtl_transport =
		container_of(path->path.transport, struct dtl_transport, transport);

	wake_up(&dtl_transport->data_ready);

	flow->original_sk_data_ready(sk);
}

static int dtl_wait_data_cond(struct dtl_transport *dtl_transport,
			      enum drbd_stream st, struct dtl_flow **rh_fl)
{
	struct drbd_transport *transport = &dtl_transport->transport;
	struct dtl_stream *stream = &dtl_transport->streams[st];
	struct drbd_path *drbd_path;
	struct dtl_flow *flow;
	int err = -ENOTCONN;

	for_each_path_ref(drbd_path, transport) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		struct socket *sock;
		struct tcp_sock *tp;
		bool have_header;

		if (!test_bit(TR_ESTABLISHED, &drbd_path->flags))
			continue;
		flow = &path->flow[st];

		sock = dtl_flow_get_sock(dtl_transport, flow);
		if (!sock)
			continue;
		tp = tcp_sk(sock->sk);
		have_header = READ_ONCE(tp->rcv_nxt) - READ_ONCE(tp->copied_seq) >=
			sizeof(struct dtl_header);
		dtl_flow_put_sock(dtl_transport, flow);

		if (flow->recv_sequence == stream->recv_sequence + 1)
			goto found;
		err = -EAGAIN;
		if (!have_header)
			continue;
		if (flow->recv_bytes)
			continue;

		*rh_fl = flow;
		err = -EBFONT; /* Abusing strange errno to activate outer loop */
		kref_put(&drbd_path->kref, drbd_destroy_path); /* aborting for_each_path_ref */
		goto out;
	}
	if (err > 0)
		err = -EAGAIN;

	goto out;
found:
	kref_put(&drbd_path->kref, drbd_destroy_path); /* aborted for_each_path_ref */
	stream->recv_sequence++;
	stream->recv_flow = flow;
	err = 0;
out:
	return err;
}

static int dtl_select_recv_flow(struct dtl_transport *dtl_transport, enum drbd_stream st,
				struct dtl_flow **flow)
{
	struct drbd_transport *transport = &dtl_transport->transport;
	struct dtl_stream *stream = &dtl_transport->streams[st];
	long rem, timeout = stream->rcvtimeo;
	int err;

	if (stream->recv_flow) {
		if (!READ_ONCE(stream->recv_flow->sock))
			return -ENOTCONN;

		*flow = stream->recv_flow;
		return 0;
	}

	while (true) {
		struct dtl_header header;
		struct dtl_flow *rh_fl;

		rem = wait_event_interruptible_timeout(dtl_transport->data_ready,
			(err = dtl_wait_data_cond(dtl_transport, st, &rh_fl)) != -EAGAIN,
			timeout);
		if (rem < 0)
			return rem;
		if (!err)
			break;
		if (err != -EBFONT)
			return err;

		err = dtl_flow_recv(dtl_transport, rh_fl, &header, sizeof(header), 0);
		if (err < 0)
			return err;
		if (err < sizeof(header)) {
			tr_warn(transport, "got too little %d\n", err);
			return -EIO;
		}
		rh_fl->recv_sequence = be32_to_cpu(header.sequence);
		rh_fl->recv_bytes = be32_to_cpu(header.bytes);
		if (rh_fl->recv_sequence == stream->recv_sequence + 1) {
			stream->recv_sequence++;
			stream->recv_flow = rh_fl;
			break;
		}
	}

	*flow = stream->recv_flow;
	return 0;
}

/* Emit deferred path events in process context. dtl_check_graceful_shutdown()
 * runs in softirq context (from dtl_state_change(), out of tcp_fin()).
 */
static void dtl_notify_work_fn(struct work_struct *work)
{
	struct dtl_transport *dtl_transport =
		container_of(work, struct dtl_transport, notify_work);
	struct drbd_transport *transport = &dtl_transport->transport;
	struct drbd_path *drbd_path;

	for_each_path_ref(drbd_path, transport) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);

		if (test_and_clear_bit(DTL_NOTIFY_PENDING, &path->flags))
			drbd_path_event(transport, drbd_path);
	}
}

static void dtl_check_graceful_shutdown(struct dtl_path *path)
{
	struct drbd_path *drbd_path = &path->path;
	struct drbd_transport *transport = path->path.transport;
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct dtl_flow *flow = &path->flow[DATA_STREAM];
	bool passive_shutdown, data_stream_consumed = true;
	struct socket *sock;
	int available = 0;

	sock = dtl_flow_get_sock(dtl_transport, flow);
	if (sock) {
		struct sock *sk = sock->sk;
		struct tcp_sock *tp = tcp_sk(sk);

		available = READ_ONCE(tp->rcv_nxt) - READ_ONCE(tp->copied_seq);
		data_stream_consumed = (sk->sk_shutdown & RCV_SHUTDOWN) && available <= 1;
		dtl_flow_put_sock(dtl_transport, flow);
	}

	passive_shutdown = test_bit(DTL_PASSIVE_SHUT_DOWN_DATA, &path->flags) &&
			   test_bit(DTL_PASSIVE_SHUT_DOWN_CONTROL, &path->flags);

	if (data_stream_consumed && passive_shutdown) {
		if (!test_bit(DTL_ACTIVE_SHUT_DOWN, &path->flags)) {
			set_bit(DTL_REESTABLISH_PATH, &path->flags);
			mod_delayed_work(system_wq, &dtl_transport->connect_work, 1);
		}

		if (test_and_clear_bit(TR_ESTABLISHED, &drbd_path->flags)) {
			atomic_dec(&dtl_transport->connected_paths);
			wake_up_all(&dtl_transport->connected_paths_change);
			set_bit(DTL_NOTIFY_PENDING, &path->flags);
			schedule_work(&dtl_transport->notify_work);
		}
	}
}

static void dtl_received(struct dtl_transport *dtl_transport, struct dtl_flow *flow, int size)
{
	struct dtl_path *path = container_of(flow, struct dtl_path, flow[flow->stream_nr]);

	if (test_bit(DTL_LOAD_BALANCE, &dtl_transport->flags)) {
		flow->recv_bytes -= size;
		if (flow->recv_bytes == 0)
			dtl_transport->streams[flow->stream_nr].recv_flow = NULL;
	}

	if (size == 0 ||
	    test_bit(DTL_PASSIVE_SHUT_DOWN_DATA, &path->flags) ||
	    test_bit(DTL_PASSIVE_SHUT_DOWN_CONTROL, &path->flags))
		dtl_check_graceful_shutdown(path);
}

static int
dtl_recv(struct drbd_transport *transport, enum drbd_stream st, void **buf, size_t size, int flags)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct dtl_flow *flow;
	void *buffer;
	int err;

	err = dtl_select_recv_flow(dtl_transport, st, &flow);
	if (err)
		return err;

	if (flags & CALLER_BUFFER) {
		buffer = *buf;
		err = dtl_flow_recv(dtl_transport, flow, buffer, size, flags & ~CALLER_BUFFER);
	} else if (flags & GROW_BUFFER) {
		TR_ASSERT(transport, *buf == dtl_transport->rbuf.base);
		buffer = dtl_transport->rbuf.pos;
		TR_ASSERT(transport, (buffer - *buf) + size <= PAGE_SIZE);

		err = dtl_flow_recv(dtl_transport, flow, buffer, size, flags & ~GROW_BUFFER);
	} else {
		buffer = dtl_transport->rbuf.base;

		err = dtl_flow_recv(dtl_transport, flow, buffer, size, flags);
		if (err > 0)
			*buf = buffer;
	}

	if (err >= 0) {
		dtl_received(dtl_transport, flow, err);
		dtl_transport->rbuf.pos = buffer + err;
	}

	return err;
}

static int
_dtl_recv_page(struct dtl_transport *dtl_transport, struct page *page, int size)
{
	void *data = kmap_local_page(page);
	void *pos = data;
	struct dtl_flow *flow;
	int err;

	while (size) {
		err = dtl_select_recv_flow(dtl_transport, DATA_STREAM, &flow);
		if (err)
			goto out;

		err = dtl_flow_recv(dtl_transport, flow, pos, min(size, flow->recv_bytes), 0);
		if (err <= 0)
			goto out;
		size -= err;
		pos += err;
		dtl_received(dtl_transport, flow, err);
	}
	err = pos - data;
out:
	kunmap_local(data);
	return err;
}

static int
dtl_recv_bio(struct drbd_transport *transport, struct bio_list *bios, size_t size,
	     unsigned int *misalign_bits)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	size_t remaining = size;
	struct page *page;
	int err;

	*misalign_bits = 0;
	do {
		size_t len;

		page = drbd_alloc_pages(transport, GFP_KERNEL, remaining);
		if (!page)
			return -ENOMEM;
		len = min(PAGE_SIZE << compound_order(page), remaining);

		err = _dtl_recv_page(dtl_transport, page, len);
		if (err <= 0)
			goto fail;
		remaining -= err;
		err = drbd_bio_add_page(transport, bios, page, len, 0);
		if (err < 0)
			goto fail;
	} while (remaining > 0);

	return size;

fail:
	drbd_free_page(transport, page);
	return err;
}

static void dtl_stats(struct drbd_transport *transport, struct drbd_transport_stats *stats)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct drbd_transport_stats s = {};
	struct drbd_path *drbd_path;

	rcu_read_lock();
	list_for_each_entry_rcu(drbd_path, &transport->paths, list) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		struct dtl_flow *flow = &path->flow[DATA_STREAM];
		struct socket *sock = dtl_flow_get_sock(dtl_transport, flow);

		if (sock) {
			struct sock *sk = sock->sk;
			struct tcp_sock *tp = tcp_sk(sk);

			s.unread_received += tp->rcv_nxt - tp->copied_seq;
			s.unacked_send += tp->write_seq - tp->snd_una;
			s.send_buffer_size += sk->sk_sndbuf;
			s.send_buffer_used += sk->sk_wmem_queued;
			dtl_flow_put_sock(dtl_transport, flow);
		}
	}
	rcu_read_unlock();

	*stats = s;
}

static void dtl_setbufsize(struct socket *sock, unsigned int snd, unsigned int rcv)
{
	struct sock *sk = sock->sk;

	/* open coded SO_SNDBUF, SO_RCVBUF */
	if (snd) {
		sk->sk_sndbuf = snd;
		sk->sk_userlocks |= SOCK_SNDBUF_LOCK;
		/* Wake up sending tasks if we upped the value. */
		sk->sk_write_space(sk);
	} else {
		sk->sk_userlocks &= ~SOCK_SNDBUF_LOCK;
	}

	if (rcv) {
		sk->sk_rcvbuf = rcv;
		sk->sk_userlocks |= SOCK_RCVBUF_LOCK;
	} else {
		sk->sk_userlocks &= ~SOCK_RCVBUF_LOCK;
	}
}

static bool dtl_path_cmp_addr(struct dtl_path *path)
{
	struct drbd_path *drbd_path = &path->path;
	int addr_size;

	addr_size = min(drbd_path->my_addr_len, drbd_path->peer_addr_len);
	return memcmp(&drbd_path->my_addr, &drbd_path->peer_addr, addr_size) > 0;
}

/* Wakes dtl_wait_connected(): this socket has left TCP_SYN_SENT. The read lock
 * pairs with dtl_hook_connecting_socket(), so the callback and the unhook that
 * drops sk_user_data cannot overlap.
 */
static void dtl_connect_state_change(struct sock *sk)
{
	struct dtl_transport *dtl_transport;

	read_lock_bh(&sk->sk_callback_lock);
	dtl_transport = sk->sk_user_data;
	if (dtl_transport) {
		dtl_transport->connecting_sk_state_change(sk);
		wake_up(&dtl_transport->connect_wait);
	}
	read_unlock_bh(&sk->sk_callback_lock);
}

static void dtl_hook_connecting_socket(struct dtl_transport *dtl_transport,
				       struct socket *sock, bool hook)
{
	struct sock *sk = sock->sk;

	write_lock_bh(&sk->sk_callback_lock);
	if (hook) {
		dtl_transport->connecting_sk_state_change = sk->sk_state_change;
		sk->sk_user_data = dtl_transport;
		sk->sk_state_change = dtl_connect_state_change;
	} else {
		sk->sk_state_change = dtl_transport->connecting_sk_state_change;
		sk->sk_user_data = NULL;
	}
	write_unlock_bh(&sk->sk_callback_lock);
}

/* Wait out a connect() that was issued non-blocking: 0 once the socket is
 * connected, the socket's error if it is not, -EINTR when the transport stopped
 * connecting, -ETIMEDOUT after connect_int. The last two lines are what
 * __inet_stream_connect() would have run for a blocking connect.
 */
static int dtl_wait_connected(struct dtl_transport *dtl_transport,
			      struct socket *sock, long timeout)
{
	struct sock *sk = sock->sk;
	long t;

	t = wait_event_interruptible_timeout(dtl_transport->connect_wait,
			!test_bit(DTL_CONNECTING, &dtl_transport->flags) ||
			(sk->sk_state != TCP_SYN_SENT &&
			 sk->sk_state != TCP_SYN_RECV),
			timeout);
	if (!test_bit(DTL_CONNECTING, &dtl_transport->flags))
		return -EINTR;
	if (t < 0)
		return t;
	if (!t)
		return -ETIMEDOUT;
	if (sk->sk_state == TCP_CLOSE)
		return sock_error(sk) ? : -ECONNABORTED;
	return 0;
}

static int
dtl_try_connect(struct drbd_transport *transport, struct dtl_path *path, struct socket **ret_sock)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	const char *what;
	struct socket *sock;
	struct sockaddr_storage my_addr, peer_addr;
	struct drbd_net_conf *nc;
	int err;
	int sndbuf_size, rcvbuf_size, connect_int;

	rcu_read_lock();
	nc = rcu_dereference(transport->net_conf);
	if (!nc) {
		rcu_read_unlock();
		return -EIO;
	}
	sndbuf_size = nc->sndbuf_size;
	rcvbuf_size = nc->rcvbuf_size;
	connect_int = nc->connect_int;
	rcu_read_unlock();

	my_addr = path->path.my_addr;
	if (my_addr.ss_family == AF_INET6)
		((struct sockaddr_in6 *)&my_addr)->sin6_port = 0;
	else
		((struct sockaddr_in *)&my_addr)->sin_port = 0; /* AF_INET & AF_SCI */

	/* The network stack might change peer_addr.ss_family, so use a copy here. */
	peer_addr = path->path.peer_addr;

	what = "sock_create_kern";
	err = sock_create_kern(path->path.net, my_addr.ss_family, SOCK_STREAM, IPPROTO_TCP,
			       &sock);
	if (err < 0) {
		sock = NULL;
		goto out;
	}

	sock->sk->sk_rcvtimeo =
	sock->sk->sk_sndtimeo = connect_int * HZ;
	dtl_setbufsize(sock, sndbuf_size, rcvbuf_size);

	/* explicitly bind to the configured IP as source IP
	 * for the outgoing connections.
	 * This is needed for multihomed hosts and to be
	 * able to use lo: interfaces for drbd.
	 * Make sure to use 0 as port number, so linux selects
	 * a free one dynamically.
	 */
	what = "bind before connect";
	err = sock->ops->bind(sock, (struct sockaddr_unsized *) &my_addr, path->path.my_addr_len);
	if (err < 0)
		goto out;

	/* connect may fail, peer not yet available. stay C_CONNECTING.
	 * Non-blocking, and waited out here: a blocking connect() can only be
	 * ended by the socket itself, and a teardown has to be able to end it.
	 */
	what = "connect";
	dtl_hook_connecting_socket(dtl_transport, sock, true);
	err = sock->ops->connect(sock, (struct sockaddr_unsized *) &peer_addr,
				   path->path.peer_addr_len, O_NONBLOCK);
	if (err == -EINPROGRESS)
		err = dtl_wait_connected(dtl_transport, sock, connect_int * HZ);
	dtl_hook_connecting_socket(dtl_transport, sock, false);
	if (err < 0) {
		switch (err) {
		case -ETIMEDOUT:
		case -EINPROGRESS:
		case -EINTR:
		case -ERESTARTSYS:
		case -ECONNREFUSED:
		case -ECONNRESET:
		case -ENETUNREACH:
		case -EHOSTDOWN:
		case -EHOSTUNREACH:
			err = -EAGAIN;
			break;
		case -EINVAL:
			err = -EADDRNOTAVAIL;
			break;
		}
	}

out:
	if (err < 0) {
		if (sock)
			sock_release(sock);
		if (err != -EAGAIN && err != -EADDRNOTAVAIL)
			tr_err(transport, "%s failed, err = %d\n", what, err);
	} else {
		*ret_sock = sock;
	}

	return err;
}

static int dtl_send_first_packet(struct dtl_transport *dtl_transport,
				 struct dtl_flow *flow, enum drbd_packet cmd)
{
	struct p_header80 h;
	int msg_flags = 0;
	int err;

	if (!flow->sock)
		return -EIO;

	if (test_bit(DTL_LOAD_BALANCE, &dtl_transport->flags)) {
		struct dtl_header hdr = { .sequence = 0, .bytes = cpu_to_be32(sizeof(h)) };

		err = _dtl_send(dtl_transport, flow, flow->sock, &hdr, sizeof(hdr),
				msg_flags | MSG_MORE);
		if (err < 0)
			return err;
	}

	h.magic = cpu_to_be32(DRBD_MAGIC);
	h.command = cpu_to_be16(cmd);
	h.length = 0;

	err = _dtl_send(dtl_transport, flow, flow->sock, &h, sizeof(h), msg_flags);

	return err;
}

/**
 * dtl_socket_release() - Shut down and release a socket no flow published
 * @sock:	the socket.
 */
static void dtl_socket_release(struct socket *sock)
{
	kernel_sock_shutdown(sock, SHUT_RDWR);
	sock_release(sock);
}

/**
 * dtl_socket_free() - Unpublish the socket of a flow and release it
 * @transport:	DRBD transport.
 * @flow:	the flow the socket belongs to.
 *
 * The caller holds sockets_mutex, so the users this waits for are the users of
 * the socket it just unpublished.
 */
static void dtl_socket_free(struct drbd_transport *transport, struct dtl_flow *flow)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct socket *s;

	lockdep_assert_held(&dtl_transport->sockets_mutex);
	s = xchg(&flow->sock, NULL);
	if (!s)
		return;

	/* The shutdown below ends in inet_shutdown(), which reports the state
	 * change to this socket's owner.  That owner is dtl_state_change(),
	 * which would read our own close as a peer disconnect, so hand the
	 * socket back to its original callback first.
	 */
	write_lock_bh(&s->sk->sk_callback_lock);
	if (s->sk->sk_state_change == dtl_state_change)
		s->sk->sk_state_change = flow->original_sk_state_change;
	write_unlock_bh(&s->sk->sk_callback_lock);

	/* Unpublish, then drop the reference the flow held.  dtl_flow_get_sock()
	 * can no longer hand this socket out, so the remaining users are the
	 * threads that are in one right now, and the shutdown gets them out.
	 */
	atomic_dec(&flow->users);
	kernel_sock_shutdown(s, SHUT_RDWR);
	wait_event(dtl_transport->flow_users_gone, !atomic_read(&flow->users));
	sock_release(s);
}

/**
 * dtl_socket_ok_or_free() - Free the socket of a flow if its connection is not okay
 * @transport:	DRBD transport.
 * @flow:	the flow the socket belongs to.
 */
static bool dtl_socket_ok_or_free(struct drbd_transport *transport, struct dtl_flow *flow)
{
	struct socket *s = flow->sock;
	bool rv = s && s->sk->sk_state == TCP_ESTABLISHED;

	if (!rv)
		dtl_socket_free(transport, flow);

	return rv;
}

static bool _dtl_path_established(struct drbd_transport *transport, struct dtl_path *path)
{
	return	dtl_socket_ok_or_free(transport, &path->flow[DATA_STREAM]) &&
		dtl_socket_ok_or_free(transport, &path->flow[CONTROL_STREAM]);
}

static bool dtl_deactivate_other_paths(struct dtl_path *path)
{
	struct drbd_transport *transport = path->path.transport;
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	bool active = test_and_clear_bit(DTL_CONNECTING, &dtl_transport->flags);
	struct drbd_path *drbd_path;

	if (active) {
		for_each_path_ref(drbd_path, transport) {
			struct dtl_path *other =
				container_of(drbd_path, struct dtl_path, path);

			if (other != path)
				dtl_path_adjust_listener(other, false);
		}
	}

	return active;
}

static bool dtl_path_established(struct drbd_transport *transport, struct dtl_path *path)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	bool lb = test_bit(DTL_LOAD_BALANCE, &dtl_transport->flags);
	struct drbd_path *drbd_path = &path->path;
	struct drbd_net_conf *nc;
	enum drbd_stream i;
	bool established;
	int timeout;

	rcu_read_lock();
	nc = rcu_dereference(transport->net_conf);
	timeout = (nc->sock_check_timeo ?: nc->ping_timeo) * HZ / 10;
	rcu_read_unlock();
	schedule_timeout_interruptible(timeout);

	mutex_lock(&dtl_transport->sockets_mutex);
	established = _dtl_path_established(transport, path);

	/* The connect worker and the accept worker both get here for the same
	 * path; the one that comes second finds it established already.
	 */
	if (established && !lb && !test_bit(TR_ESTABLISHED, &drbd_path->flags)) {
		established = dtl_deactivate_other_paths(path);

		if (!established) {
			dtl_socket_free(transport, &path->flow[DATA_STREAM]);
			dtl_socket_free(transport, &path->flow[CONTROL_STREAM]);
		}
	}

	if (!established) {
		if (test_and_clear_bit(TR_ESTABLISHED, &drbd_path->flags)) {
			atomic_dec(&dtl_transport->connected_paths);
			drbd_path_event(transport, drbd_path);
		}
	} else if (!test_and_set_bit(TR_ESTABLISHED, &drbd_path->flags)) {
		if (atomic_inc_return(&dtl_transport->connected_paths) == 1)
			dtl_transport->first_control_is_server = path->control_is_server;

		for (i = DATA_STREAM; i <= CONTROL_STREAM; i++) {
			if (lb) {
				path->flow[i].recv_sequence = 0;
				path->flow[i].recv_bytes = 0;
			} else {
				path->flow[i].recv_sequence = 1;
				path->flow[i].recv_bytes = INT_MAX;
				dtl_transport->streams[i].recv_flow = &path->flow[i];
			}
		}
		wake_up(&dtl_transport->data_ready);
		drbd_put_listener(drbd_path);
		dtl_set_socket_callbacks(dtl_transport, &path->flow[DATA_STREAM]);
		dtl_set_socket_callbacks(dtl_transport, &path->flow[CONTROL_STREAM]);
		drbd_path_event(transport, drbd_path);
	}
	mutex_unlock(&dtl_transport->sockets_mutex);

	return established;
}

static void unregister_state_change(struct sock *sk, struct dtl_listener *listener)
{
	write_lock_bh(&sk->sk_callback_lock);
	sk->sk_state_change = listener->original_sk_state_change;
	sk->sk_user_data = NULL;
	write_unlock_bh(&sk->sk_callback_lock);
}


static int dtl_receive_first_packet(struct dtl_transport *dtl_transport, struct dtl_path *path,
				    struct socket *sock)
{
	struct drbd_transport *transport = &dtl_transport->transport;
	struct p_header80 header;
	struct drbd_net_conf *nc;
	int err;

	rcu_read_lock();
	nc = rcu_dereference(transport->net_conf);
	if (!nc) {
		rcu_read_unlock();
		return -EIO;
	}
	sock->sk->sk_rcvtimeo = nc->ping_timeo * 4 * HZ / 10;
	rcu_read_unlock();

	if (test_bit(DTL_LOAD_BALANCE, &dtl_transport->flags)) {
		struct dtl_header hdr;

		err = dtl_recv_short(sock, &hdr, sizeof(hdr), 0);
		if (err != sizeof(hdr)) {
			if (err >= 0)
				err = -EIO;
			return err;
		}
	}
	err = dtl_recv_short(sock, &header, sizeof(header), 0);
	if (err != sizeof(header)) {
		if (err >= 0)
			err = -EIO;
		return err;
	}
	if (header.magic != cpu_to_be32(DRBD_MAGIC)) {
		tr_err(transport, "Wrong magic value 0x%08x in receive_first_packet\n",
			 be32_to_cpu(header.magic));
		return -EINVAL;
	}
	return be16_to_cpu(header.command);
}

/* On success the caller owns a reference on the returned flow's socket. */
static struct dtl_flow *dtl_control_next_flow_in_seq(struct dtl_transport *dtl_transport,
						     struct socket **sockp)
{
	struct dtl_stream *stream = &dtl_transport->streams[CONTROL_STREAM];
	struct drbd_transport *transport = &dtl_transport->transport;
	struct drbd_path *drbd_path;
	struct socket *sock = NULL;
	struct dtl_flow *flow;

	rcu_read_lock();
	list_for_each_entry_rcu(drbd_path, &transport->paths, list) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		struct tcp_sock *tp;

		flow = &path->flow[CONTROL_STREAM];
		if (flow->recv_sequence != stream->recv_sequence + 1 || flow->recv_bytes <= 0)
			continue;
		sock = dtl_flow_get_sock(dtl_transport, flow);
		if (!sock)
			continue;
		tp = tcp_sk(sock->sk);
		if (READ_ONCE(tp->rcv_nxt) - READ_ONCE(tp->copied_seq))
			goto found;
		dtl_flow_put_sock(dtl_transport, flow);
		sock = NULL;
	}
	flow = NULL;
found:
	rcu_read_unlock();
	*sockp = sock;
	return flow;
}

static int dtl_control_tcp_input(read_descriptor_t *rd_desc, struct sk_buff *skb,
				 unsigned int offset, size_t len)
{
	struct dtl_flow *flow = rd_desc->arg.data;
	struct dtl_path *path = container_of(flow, struct dtl_path, flow[flow->stream_nr]);
	struct dtl_transport *dtl_transport =
		container_of(path->path.transport, struct dtl_transport, transport);
	struct dtl_stream *stream = &dtl_transport->streams[CONTROL_STREAM];
	struct drbd_transport *transport = &dtl_transport->transport;
	int overall_avail, avail, consumed = 0;
	struct drbd_const_buffer buffer;
	struct skb_seq_state seq;

	if (flow->recv_bytes &&
	    flow->recv_sequence != stream->recv_sequence + 1)
		return 0;

	skb_prepare_seq_read(skb, offset, skb->len, &seq);
	do {
		/*
		 * skb_seq_read() returns the length of the block assigned to buffer. This might
		 * be more than is actually ready, so we ensure we only mark as available what
		 * is ready.
		 */
		overall_avail = skb_seq_read(consumed, &buffer.buffer, &seq);
		if (!overall_avail)
			break;
		avail = min_t(int, overall_avail, len - consumed);
		while (avail) {
			if (flow->recv_bytes == 0) {
				const struct dtl_header *hdr = (struct dtl_header *)buffer.buffer;
				int size = sizeof(struct dtl_header);
				bool hdr_frag = flow->control_reassemble.avail || avail < size;

				if (hdr_frag) {
					int cra = flow->control_reassemble.avail;

					size = min(size - cra, avail);
					memcpy(flow->control_reassemble.bytes + cra, hdr, size);
					flow->control_reassemble.avail += size;
				}
				consumed += size;
				avail -= size;
				buffer.buffer += size;
				if (hdr_frag) {
					if (flow->control_reassemble.avail < sizeof(*hdr))
						continue;
					hdr = &flow->control_reassemble.header;
					flow->control_reassemble.avail = 0;
				}

				flow->recv_sequence = be32_to_cpu(hdr->sequence);
				flow->recv_bytes = be32_to_cpu(hdr->bytes);
				if (flow->recv_sequence != stream->recv_sequence + 1)
					goto out;
			}
			buffer.avail = min(flow->recv_bytes, avail);
			if (!buffer.avail)
				continue;
			consumed += buffer.avail;
			avail -= buffer.avail;
			if (test_bit(DTL_LOAD_BALANCE, &dtl_transport->flags))
				flow->recv_bytes -= buffer.avail;
			drbd_control_data_ready(transport, &buffer);
			if (flow->recv_bytes == 0)
				stream->recv_sequence++;
		}
	} while (consumed < len);
out:
	skb_abort_seq_read(&seq);
	return consumed;
}

static void dtl_control_data_ready(struct sock *sk)
{
	struct dtl_flow *flow = sk->sk_user_data;
	struct dtl_path *path = container_of(flow, struct dtl_path, flow[flow->stream_nr]);
	struct dtl_transport *dtl_transport =
		container_of(path->path.transport, struct dtl_transport, transport);
	struct socket *sock;

	read_descriptor_t rd_desc = {
		.count = 1,
		.arg = { .data = flow },
	};
	mod_timer(&dtl_transport->control_timer, jiffies + sk->sk_rcvtimeo);

	spin_lock_bh(&dtl_transport->control_recv_lock);
	tcp_read_sock(sk, &rd_desc, dtl_control_tcp_input);

	/* in case another flow became the next in sequence */
	while ((flow = dtl_control_next_flow_in_seq(dtl_transport, &sock))) {
		rd_desc.arg.data = flow;
		tcp_read_sock(sock->sk, &rd_desc, dtl_control_tcp_input);
		dtl_flow_put_sock(dtl_transport, flow);
	}
	spin_unlock_bh(&dtl_transport->control_recv_lock);
}

static void dtl_state_change(struct sock *sk)
{
	struct dtl_flow *flow = sk->sk_user_data;
	struct dtl_path *path = container_of(flow, struct dtl_path, flow[flow->stream_nr]);
	struct dtl_transport *dtl_transport =
		container_of(path->path.transport, struct dtl_transport, transport);
	struct drbd_transport *transport = &dtl_transport->transport;

	flow->original_sk_state_change(sk);

	if (!test_bit(TR_ESTABLISHED, &path->path.flags))
		return;

	/* RCV_SHUTDOWN is set whenever we receive the peer's FIN */
	if (sk->sk_shutdown & RCV_SHUTDOWN) {
		if (flow->stream_nr == DATA_STREAM)
			set_bit(DTL_PASSIVE_SHUT_DOWN_DATA, &path->flags);
		else
			set_bit(DTL_PASSIVE_SHUT_DOWN_CONTROL, &path->flags);
	}

	dtl_check_graceful_shutdown(path);

	if (atomic_read(&dtl_transport->connected_paths) == 0 &&
	    test_bit(DTL_PASSIVE_SHUT_DOWN_DATA, &path->flags) &&
	    test_bit(DTL_PASSIVE_SHUT_DOWN_CONTROL, &path->flags)) {
		clear_bit(DTL_CONNECTING, &dtl_transport->flags);
		if (flow->stream_nr == CONTROL_STREAM)
			drbd_control_event(transport, CLOSED_BY_PEER);
		return;
	}

	/* connection reset (RST sets sk_err) or unexpected close */
	if (sk->sk_err ||
	    (!test_bit(DTL_ACTIVE_SHUT_DOWN, &path->flags) &&
	     sk->sk_state == TCP_CLOSE && !(sk->sk_shutdown & RCV_SHUTDOWN)))
		drbd_control_event(transport, CLOSED_BY_PEER);
}

static void dtl_incoming_connection(struct sock *sk)
{
	struct dtl_listener *listener = sk->sk_user_data;
	void (*state_change)(struct sock *sk);

	state_change = listener->original_sk_state_change;
	state_change(sk);

	spin_lock(&listener->listener.waiters_lock);
	listener->listener.pending_accepts++;
	spin_unlock(&listener->listener.waiters_lock);
	kref_get(&listener->listener.kref);
	if (!schedule_work(&listener->accept_work))
		kref_put(&listener->listener.kref, drbd_listener_destroy);
}

static void dtl_control_timer_fn(struct timer_list *t)
{
	struct dtl_transport *dtl_transport = timer_container_of(dtl_transport, t, control_timer);
	struct drbd_transport *transport = &dtl_transport->transport;

	drbd_control_event(transport, TIMEOUT);
}

static void dtl_destroy_listener(struct drbd_listener *generic_listener)
{
	struct dtl_listener *listener =
		container_of(generic_listener, struct dtl_listener, listener);

	if (!listener->s_listen)
		return;
	unregister_state_change(listener->s_listen->sk, listener);
	sock_release(listener->s_listen);
}

static int dtl_init_listener(struct drbd_transport *transport,
			     const struct sockaddr *addr,
			     struct net *net,
			     struct drbd_listener *drbd_listener)
{
	int err, sndbuf_size, rcvbuf_size, addr_len;
	struct sockaddr_storage my_addr;
	struct dtl_listener *listener = container_of(drbd_listener, struct dtl_listener, listener);
	struct socket *s_listen;
	struct drbd_net_conf *nc;
	const char *what = "";


	INIT_WORK(&listener->accept_work, dtl_accept_work_fn);
	rcu_read_lock();
	nc = rcu_dereference(transport->net_conf);
	if (!nc) {
		rcu_read_unlock();
		return -EINVAL;
	}
	sndbuf_size = nc->sndbuf_size;
	rcvbuf_size = nc->rcvbuf_size;
	rcu_read_unlock();

	my_addr = *(struct sockaddr_storage *)addr;

	err = sock_create_kern(net, my_addr.ss_family, SOCK_STREAM, IPPROTO_TCP, &s_listen);
	if (err < 0) {
		s_listen = NULL;
		what = "sock_create_kern";
		goto out;
	}

	s_listen->sk->sk_reuse = SK_CAN_REUSE; /* SO_REUSEADDR */
	dtl_setbufsize(s_listen, sndbuf_size, rcvbuf_size);

	addr_len = addr->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6)
		: sizeof(struct sockaddr_in);

	err = s_listen->ops->bind(s_listen, (struct sockaddr_unsized *)&my_addr, addr_len);
	if (err < 0) {
		what = "bind before listen";
		goto out;
	}

	listener->s_listen = s_listen;
	write_lock_bh(&s_listen->sk->sk_callback_lock);
	listener->original_sk_state_change = s_listen->sk->sk_state_change;
	s_listen->sk->sk_state_change = dtl_incoming_connection;
	s_listen->sk->sk_user_data = listener;
	write_unlock_bh(&s_listen->sk->sk_callback_lock);

	err = s_listen->ops->listen(s_listen, DRBD_PEERS_MAX * 2);
	if (err < 0) {
		/* Released below; keep dtl_destroy_listener() off it. */
		unregister_state_change(s_listen->sk, listener);
		listener->s_listen = NULL;
		what = "listen";
		goto out;
	}

	listener->listener.listen_addr = my_addr;

	return 0;
out:
	if (s_listen)
		sock_release(s_listen);

	if (err < 0 &&
	    err != -EAGAIN && err != -EINTR && err != -ERESTARTSYS && err != -EADDRINUSE &&
	    err != -EADDRNOTAVAIL)
		tr_err(transport, "%s failed, err = %d\n", what, err);

	return err;
}

static void dtl_setup_socket(struct dtl_transport *dtl_transport, struct socket *sock,
			     struct dtl_flow *flow)
{
	struct drbd_transport *transport = &dtl_transport->transport;
	bool use_for_data = flow->stream_nr == DATA_STREAM;
	struct drbd_net_conf *nc;
	long timeout = HZ;

	lockdep_assert_held(&dtl_transport->sockets_mutex);
	sock->sk->sk_reuse = SK_CAN_REUSE; /* SO_REUSEADDR */
	/* We are a block device, we are in the write-out path,
	 * we may need memory to facilitate memory reclaim
	 */
	sock->sk->sk_use_task_frag = false;
	sock->sk->sk_allocation = GFP_ATOMIC;
	sk_set_memalloc(sock->sk);

	sock->sk->sk_priority = use_for_data ? TC_PRIO_INTERACTIVE_BULK : TC_PRIO_INTERACTIVE;
	tcp_sock_set_nodelay(sock->sk);

	rcu_read_lock();
	nc = rcu_dereference(transport->net_conf);
	if (nc)
		timeout = nc->timeout * HZ / 10;
	rcu_read_unlock();

	sock->sk->sk_sndtimeo = timeout;
	sock_set_keepalive(sock->sk);

	if (use_for_data) {
		if (drbd_keepidle)
			tcp_sock_set_keepidle(sock->sk, drbd_keepidle);
		if (drbd_keepcnt)
			tcp_sock_set_keepcnt(sock->sk, drbd_keepcnt);
		if (drbd_keepintvl)
			tcp_sock_set_keepintvl(sock->sk, drbd_keepintvl);
	}
	/* The reference the flow itself holds; dtl_socket_free() drops it. */
	atomic_set(&flow->users, 1);
	/* Pairs with the acquire in dtl_flow_get_sock(): a thread that gets
	 * this socket sees the setup above.
	 */
	smp_store_release(&flow->sock, sock);
}

static void dtl_set_socket_callbacks(struct dtl_transport *dtl_transport, struct dtl_flow *flow)
{
	bool use_for_data = flow->stream_nr == DATA_STREAM;
	struct socket *sock = flow->sock;

	write_lock_bh(&sock->sk->sk_callback_lock);
	if (sock->sk->sk_data_ready != dtl_data_ready &&
	    sock->sk->sk_data_ready != dtl_control_data_ready) {
		sock->sk->sk_user_data = flow;
		flow->original_sk_data_ready = sock->sk->sk_data_ready;
		flow->original_sk_state_change = sock->sk->sk_state_change;
		sock->sk->sk_state_change = dtl_state_change;
		if (use_for_data) {
			flow->original_sk_write_space = sock->sk->sk_write_space;
			sock->sk->sk_data_ready = dtl_data_ready;
			sock->sk->sk_write_space = dtl_write_space;
		} else {
			sock->sk->sk_data_ready = dtl_control_data_ready;
		}
	}
	write_unlock_bh(&sock->sk->sk_callback_lock);
}

static void dtl_do_first_packet(struct dtl_transport *dtl_transport, struct dtl_path *path,
				struct socket *s)
{
	struct drbd_transport *transport = &dtl_transport->transport;
	int fp;

	fp = dtl_receive_first_packet(dtl_transport, path, s);

	mutex_lock(&dtl_transport->sockets_mutex);
	dtl_socket_ok_or_free(transport, &path->flow[DATA_STREAM]);
	dtl_socket_ok_or_free(transport, &path->flow[CONTROL_STREAM]);

	switch (fp) {
	case P_INITIAL_DATA:
		if (path->flow[DATA_STREAM].sock)
			tr_warn(transport, "initial packet S crossed\n");
		dtl_socket_free(transport, &path->flow[DATA_STREAM]);
		dtl_setup_socket(dtl_transport, s, &path->flow[DATA_STREAM]);
		break;
	case P_INITIAL_META:
		if (path->flow[CONTROL_STREAM].sock)
			tr_warn(transport, "initial packet M crossed\n");
		dtl_socket_free(transport, &path->flow[CONTROL_STREAM]);
		dtl_setup_socket(dtl_transport, s, &path->flow[CONTROL_STREAM]);
		path->control_is_server = true;
		break;
	default:
		mutex_unlock(&dtl_transport->sockets_mutex);
		tr_warn(transport, "Error receiving initial packet. err = %d\n", fp);
		dtl_socket_release(s);
		return;
	}
	mutex_unlock(&dtl_transport->sockets_mutex);

	if (!dtl_path_established(transport, path)) {
		/* successful accept, not yet both -> speed up next connect attempt */
		if (test_bit(DTL_CONNECTING, &dtl_transport->flags))
			mod_delayed_work(system_wq, &dtl_transport->connect_work, 1);
	}

	if (!dtl_transport->err && fp < 0)
		dtl_transport->err = fp;

	wake_up_all(&dtl_transport->connected_paths_change);
}

static void dtl_accept_work_fn(struct work_struct *work)
{
	struct dtl_listener *listener = container_of(work, struct dtl_listener, accept_work);
	struct dtl_transport *dtl_transport;
	struct drbd_path *drbd_path;
	struct dtl_path *path;
	struct socket *s;
	int err, tries = 5;

	while (listener->listener.pending_accepts && tries > 0) {
		struct sockaddr_storage peer_addr;

		s = NULL;
		err = kernel_accept(listener->s_listen, &s, O_NONBLOCK);

		tries--;
		if (err || !s)
			continue;

		unregister_state_change(s->sk, listener);
		s->ops->getname(s, (struct sockaddr *)&peer_addr, 2);

		spin_lock_bh(&listener->listener.waiters_lock);
		listener->listener.pending_accepts--;
		drbd_path = drbd_find_path_by_addr(&listener->listener, &peer_addr);
		if (drbd_path)
			kref_get(&drbd_path->kref);
		spin_unlock_bh(&listener->listener.waiters_lock);

		if (!drbd_path) {
			switch (peer_addr.ss_family) {
				struct sockaddr_in6 *from_sin6;
				struct sockaddr_in *from_sin;

			case AF_INET6:
				from_sin6 = (struct sockaddr_in6 *)&peer_addr;
				pr_notice("drbd: Closing unexpected connection from %pI6\n",
					  &from_sin6->sin6_addr);
				break;
			default:
				from_sin = (struct sockaddr_in *)&peer_addr;
				pr_notice("drbd: Closing unexpected connection from %pI4\n",
					  &from_sin->sin_addr);
				break;
			}
			kernel_sock_shutdown(s, SHUT_RDWR);
			sock_release(s);
			continue;
		}

		path = container_of(drbd_path, struct dtl_path, path);
		dtl_transport = container_of(path->path.transport, struct dtl_transport, transport);

		/* Do not add sockets to a path after DTL_CONNECTING was cleared
		 * or to a path that is being removed (DTL_ACTIVE_SHUT_DOWN).
		 */
		if (test_bit(DTL_CONNECTING, &dtl_transport->flags) &&
		    !test_bit(DTL_ACTIVE_SHUT_DOWN, &path->flags)) {
			dtl_do_first_packet(dtl_transport, path, s);
		} else {
			kernel_sock_shutdown(s, SHUT_RDWR);
			sock_release(s);
		}
		kref_put(&drbd_path->kref, drbd_destroy_path);
	}
	kref_put(&listener->listener.kref, drbd_listener_destroy);
}

static void dtl_connect_work_fn(struct work_struct *work)
{
	struct dtl_transport *dtl_transport =
		container_of(work, struct dtl_transport, connect_work.work);
	struct drbd_transport *transport = &dtl_transport->transport;
	int connected_paths = atomic_read(&dtl_transport->connected_paths);
	int err, nr_paths = 0, to_connect = 0, err_ret = 0;
	struct drbd_path *drbd_path;

	for_each_path_ref(drbd_path, transport) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		struct socket *s = NULL;
		bool use_for_data, established;
		struct dtl_flow tmp_flow;
		struct dtl_flow *flow;

		nr_paths++;

		if (!test_bit(DTL_CONNECTING, &dtl_transport->flags)) {
			kref_put(&drbd_path->kref, drbd_destroy_path);
			break;
		}

		/* Skip paths being removed; don't free sockets out from under dtl_remove_path() */
		if (test_bit(DTL_ACTIVE_SHUT_DOWN, &path->flags))
			continue;

		mutex_lock(&dtl_transport->sockets_mutex);
		established = _dtl_path_established(transport, path);
		mutex_unlock(&dtl_transport->sockets_mutex);
		if (established)
			continue;

		if (test_and_clear_bit(DTL_REESTABLISH_PATH, &path->flags)) {
			bool connect = test_bit(DTL_CONNECTING, &dtl_transport->flags);

			path->flags = 0; /* clear DTL_PASSIVE_SHUT_DOWN* */
			drbd_path_event(transport, drbd_path);
			mutex_lock(&dtl_transport->sockets_mutex);
			dtl_socket_free(transport, &path->flow[DATA_STREAM]);
			dtl_socket_free(transport, &path->flow[CONTROL_STREAM]);
			mutex_unlock(&dtl_transport->sockets_mutex);
			drbd_path->flags = 0; /* clear TR_ESTABLISHED */
			dtl_path_adjust_listener(path, connect);
			if (!connect)
				continue;
		}

		to_connect++;
		err = dtl_try_connect(transport, path, &s);
		if (err < 0) {
			if (err != -EAGAIN && err != -EADDRNOTAVAIL && !err_ret)
				err_ret = err;
			continue;
		}

		/* Re-check after potentially long blocking connect */
		if (test_bit(DTL_ACTIVE_SHUT_DOWN, &path->flags)) {
			dtl_socket_release(s);
			continue;
		}

		mutex_lock(&dtl_transport->sockets_mutex);
		dtl_socket_ok_or_free(transport, &path->flow[DATA_STREAM]);
		dtl_socket_ok_or_free(transport, &path->flow[CONTROL_STREAM]);

		if (!path->flow[DATA_STREAM].sock && !path->flow[CONTROL_STREAM].sock) {
			use_for_data = dtl_path_cmp_addr(path);
		} else if (!path->flow[DATA_STREAM].sock) {
			use_for_data = true;
		} else {
			if (path->flow[CONTROL_STREAM].sock) {
				tr_err(transport, "Logic error in conn_connect()\n");
				mutex_unlock(&dtl_transport->sockets_mutex);
				dtl_socket_release(s);
				continue;
			}
			use_for_data = false;
		}

		flow = &path->flow[use_for_data ? DATA_STREAM : CONTROL_STREAM];
		tmp_flow = *flow;
		tmp_flow.sock = s;
		mutex_unlock(&dtl_transport->sockets_mutex);

		err = dtl_send_first_packet(dtl_transport, &tmp_flow,
					    use_for_data ? P_INITIAL_DATA : P_INITIAL_META);
		if (err < 0) {
			tr_warn(transport, "Error sending initial packet: %d\n", err);
			dtl_socket_release(s);
			continue;
		}

		/* The accept worker may have published into this flow meanwhile.
		 * As on the accept side, the socket published later wins.
		 */
		mutex_lock(&dtl_transport->sockets_mutex);
		if (flow->sock) {
			tr_warn(transport, "initial packet %c crossed, dropping this socket\n",
				use_for_data ? 'S' : 'M');
			mutex_unlock(&dtl_transport->sockets_mutex);
			dtl_socket_release(s);
			continue;
		}
		dtl_setup_socket(dtl_transport, s, flow);
		if (!use_for_data)
			path->control_is_server = false;
		mutex_unlock(&dtl_transport->sockets_mutex);

		dtl_path_established(transport, path);
	}

	if (to_connect && test_bit(DTL_CONNECTING, &dtl_transport->flags)) {
		struct drbd_net_conf *nc;
		int connect_int = HZ;

		rcu_read_lock();
		nc = rcu_dereference(transport->net_conf);
		if (nc)
			connect_int = nc->connect_int;
		rcu_read_unlock();

		schedule_delayed_work(&dtl_transport->connect_work, connect_int * HZ);
	}

	if (nr_paths == to_connect && err_ret && !dtl_transport->err)
		dtl_transport->err = err_ret;

	if (connected_paths != atomic_read(&dtl_transport->connected_paths) || err_ret)
		wake_up_all(&dtl_transport->connected_paths_change);
}

static int dtl_path_adjust_listener(struct dtl_path *path, bool active)
{
	struct drbd_path *drbd_path = &path->path;
	struct drbd_listener *listener = READ_ONCE(drbd_path->listener);
	int err = 0;

	if (!active && listener)
		drbd_put_listener(drbd_path);
	else if (active && !listener)
		err = drbd_get_listener(drbd_path);

	return err;
}

static int dtl_set_active(struct drbd_transport *transport, bool active)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct drbd_path *drbd_path;

	if (active) {
		set_bit(DTL_CONNECTING, &dtl_transport->flags);
	} else {
		clear_bit(DTL_CONNECTING, &dtl_transport->flags);
		wake_up_all(&dtl_transport->connect_wait);	/* abort a connect */
	}

	for_each_path_ref(drbd_path, transport) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		enum drbd_stream i;
		int err;

		mutex_lock(&dtl_transport->sockets_mutex);
		for (i = DATA_STREAM; i <= CONTROL_STREAM; i++)
			dtl_socket_free(transport, &path->flow[i]);
		mutex_unlock(&dtl_transport->sockets_mutex);

		err = dtl_path_adjust_listener(path, active);

		if (err) {
			kref_put(&drbd_path->kref, drbd_destroy_path);
			return err;
		}
	}
	return 0;
}

static int dtl_prepare_connect(struct drbd_transport *transport)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);

	atomic_set(&dtl_transport->connected_paths, 0);
	dtl_transport->err = 0;
	timer_delete_sync(&dtl_transport->control_timer);

	/* Drops a leftover signal but honours a stop request: with the peer
	 * gone that is the only exit from dtl_connect()'s wait.
	 */
	if (drbd_should_abort_listening(transport))
		dtl_transport->err = -ERESTARTSYS;
	else
		dtl_transport->err = dtl_set_active(transport, true);

	return dtl_transport->err;
}

static int dtl_connect(struct drbd_transport *transport)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	int err;

	schedule_work(&dtl_transport->connect_work.work);
	err = wait_event_interruptible(dtl_transport->connected_paths_change,
				       atomic_read(&dtl_transport->connected_paths) > 0);

	if (err < 0)
		dtl_transport->err = err;

	/* Both ends must decide the bit from the same socket, whichever
	 * socket completed the path on either end.
	 */
	if (!dtl_transport->err) {
		mutex_lock(&dtl_transport->sockets_mutex);
		if (dtl_transport->first_control_is_server)
			set_bit(RESOLVE_CONFLICTS, &transport->flags);
		else
			clear_bit(RESOLVE_CONFLICTS, &transport->flags);
		mutex_unlock(&dtl_transport->sockets_mutex);
	}

	return dtl_transport->err;
}

static void dtl_finish_connect(struct drbd_transport *transport)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	bool lb = test_bit(DTL_LOAD_BALANCE, &dtl_transport->flags);
	enum drbd_stream i;

	if (dtl_transport->err) {
		dtl_set_active(transport, false);
		cancel_delayed_work_sync(&dtl_transport->connect_work);
	}

	for (i = DATA_STREAM; i <= CONTROL_STREAM; i++) {
		dtl_transport->streams[i].send_sequence = 1;
		dtl_transport->streams[i].recv_sequence = 0;
		if (lb)
			dtl_transport->streams[i].recv_flow = NULL;
	}
}

static int dtl_net_conf_change(struct drbd_transport *transport,
			       struct drbd_net_conf *new_net_conf)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct drbd_path *drbd_path;

	if (new_net_conf->load_balance_paths)
		__set_bit(DTL_LOAD_BALANCE, &dtl_transport->flags);

	for_each_path_ref(drbd_path, transport) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		enum drbd_stream i;

		for (i = DATA_STREAM; i <= CONTROL_STREAM; i++) {
			struct dtl_flow *flow = &path->flow[i];
			struct socket *sock = dtl_flow_get_sock(dtl_transport, flow);

			if (!sock)
				continue;
			dtl_setbufsize(sock, new_net_conf->sndbuf_size,
				       new_net_conf->rcvbuf_size);
			dtl_flow_put_sock(dtl_transport, flow);
		}
	}

	return 0;
}

static void dtl_set_rcvtimeo(struct drbd_transport *transport, enum drbd_stream st, long timeout)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct dtl_stream *stream = &dtl_transport->streams[st];
	struct drbd_path *drbd_path;

	stream->rcvtimeo = timeout;
	for_each_path_ref(drbd_path, transport) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		struct dtl_flow *flow = &path->flow[st];
		struct socket *sock = dtl_flow_get_sock(dtl_transport, flow);

		if (!sock)
			continue;
		sock->sk->sk_rcvtimeo = timeout;
		dtl_flow_put_sock(dtl_transport, flow);

		if (st == CONTROL_STREAM)
			mod_timer(&dtl_transport->control_timer, jiffies + timeout);
	}
}

static long dtl_get_rcvtimeo(struct drbd_transport *transport, enum drbd_stream st)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct dtl_stream *stream = &dtl_transport->streams[st];

	return stream->rcvtimeo;
}

static bool dtl_stream_ok(struct drbd_transport *transport, enum drbd_stream stream)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct drbd_path *drbd_path;
	bool established = false;

	rcu_read_lock();
	list_for_each_entry_rcu(drbd_path, &transport->paths, list) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		struct dtl_flow *flow = &path->flow[stream];
		struct socket *sock = dtl_flow_get_sock(dtl_transport, flow);

		if (!sock)
			continue;
		established = sock->sk && sock->sk->sk_state == TCP_ESTABLISHED;
		dtl_flow_put_sock(dtl_transport, flow);
		if (established)
			break;
	}
	rcu_read_unlock();

	return established;
}

static void dtl_write_space(struct sock *sk)
{
	struct dtl_flow *flow = sk->sk_user_data;
	struct dtl_path *path = container_of(flow, struct dtl_path, flow[flow->stream_nr]);
	struct dtl_transport *dtl_transport =
		container_of(path->path.transport, struct dtl_transport, transport);

	flow->original_sk_write_space(sk);
	wake_up(&dtl_transport->write_space);
}

static int dtl_select_send_flow_cond(struct dtl_transport *dtl_transport,
			      enum drbd_stream st, struct dtl_flow **result)
{
	struct drbd_transport *transport = &dtl_transport->transport;
	int best_wmem = INT_MAX;
	struct drbd_path *drbd_path;
	struct dtl_flow *best = NULL;
	bool empty;

	rcu_read_lock();
	list_for_each_entry_rcu(drbd_path, &transport->paths, list) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		struct dtl_flow *flow = &path->flow[st];
		struct socket *sock;
		struct sock *sk;
		int wmem;

		if (!test_bit(TR_ESTABLISHED, &drbd_path->flags) ||
		    test_bit(DTL_PASSIVE_SHUT_DOWN_DATA, &path->flags) ||
		    test_bit(DTL_PASSIVE_SHUT_DOWN_CONTROL, &path->flags) ||
		    test_bit(DTL_ACTIVE_SHUT_DOWN, &path->flags))
			continue;

		sock = dtl_flow_get_sock(dtl_transport, flow);
		if (!sock)
			continue;
		sk = sock->sk;
		wmem = sk_stream_min_wspace(sk);
		/* int wmem_queued = READ_ONCE(sk->sk_wmem_queued); */

		if (st == DATA_STREAM) {
			if (wmem < best_wmem && wmem < sk->sk_sndbuf) {
				best = flow;
				best_wmem = wmem;
			}
		} else if (wmem < sk->sk_sndbuf) {
			best = flow;
		}
		dtl_flow_put_sock(dtl_transport, flow);

		/* Only use first established control flow. */
		if (st != DATA_STREAM)
			break;
	}
	empty = list_empty(&transport->paths);
	rcu_read_unlock();

	if (!best) {
		if (empty)
			return -ENOTCONN;

		set_bit(NET_CONGESTED, &dtl_transport->transport.flags);
		return -EAGAIN;
	}
	clear_bit(NET_CONGESTED, &dtl_transport->transport.flags);

	*result = best;
	return 0;
}

static int dtl_select_send_flow(struct dtl_transport *dtl_transport,
				enum drbd_stream st, struct dtl_flow **result)
{
	struct drbd_transport *transport = &dtl_transport->transport;
	struct drbd_net_conf *nc;
	long rem, timeout = HZ;
	int err;

	rcu_read_lock();
	nc = rcu_dereference(transport->net_conf);
	if (nc)
		timeout = nc->timeout * HZ / 10;
	rcu_read_unlock();

	rem = wait_event_interruptible_timeout(dtl_transport->write_space,
		(err = dtl_select_send_flow_cond(dtl_transport, st, result)) != -EAGAIN,
		timeout);

	return rem < 0 ? rem : err;
}

/* The caller holds @sock as a user of @flow. */
static int _dtl_send_page(struct dtl_transport *dtl_transport, struct dtl_flow *flow,
			  struct socket *sock, struct page *page, int offset, size_t size,
			  unsigned int msg_flags)
{
	struct msghdr msg = { .msg_flags = msg_flags | MSG_NOSIGNAL };
	struct drbd_transport *transport = &dtl_transport->transport;
	struct bio_vec bvec;
	int len = size;
	int err = -EIO;

	do {
		int sent;

		bvec_set_page(&bvec, page, len, offset);
		iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, &bvec, 1, len);

		sent = sock_sendmsg(sock, &msg);
		if (sent <= 0) {
			if (sent == -EAGAIN) {
				if (drbd_stream_send_timed_out(transport, flow->stream_nr))
					break;
				continue;
			}
			tr_warn(transport, "%s: size=%d len=%d sent=%d\n",
			     __func__, (int)size, len, sent);
			if (sent < 0)
				err = sent;
			break;
		}
		len    -= sent;
		offset += sent;
		/* NOTE: it may take up to twice the socket timeout to have it
		 * return -EAGAIN, the first timeout will likely happen with a
		 * partial send, masking the timeout.  Maybe we want to export
		 * drbd_stream_should_continue_after_partial_send(transport, stream)
		 * and add that to the while() condition below.
		 */
	} while (len > 0 /* THINK && peer_device->repl_state[NOW] >= L_ESTABLISHED */);

	if (len == 0)
		err = 0;

	return err;
}

static int dtl_send_page(struct drbd_transport *transport, enum drbd_stream stream,
			 struct page *page, int offset, size_t size, unsigned int msg_flags)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct dtl_header header;
	struct dtl_flow *flow;
	struct socket *sock;
	int err;

	err = dtl_select_send_flow(dtl_transport, stream, &flow);
	if (err)
		return err;

	sock = dtl_flow_get_sock(dtl_transport, flow);
	if (!sock)
		return -ECONNRESET;

	if (test_bit(DTL_LOAD_BALANCE, &dtl_transport->flags)) {
		header.sequence = cpu_to_be32(dtl_transport->streams[stream].send_sequence++);
		header.bytes = cpu_to_be32(size);

		err = _dtl_send(dtl_transport, flow, sock, &header, sizeof(header),
				msg_flags | MSG_MORE);
		if (err < 0)
			goto out;
	}
	err = _dtl_send_page(dtl_transport, flow, sock, page, offset, size, msg_flags);

out:
	dtl_flow_put_sock(dtl_transport, flow);
	return err;
}

/* Dedicated function to make the comparison of signed ints. */
static bool dtl_exceeds_wmem_available(long long size, long long wmem_available)
{
	return size > wmem_available;
}

static int dtl_bio_chunk_size_available(struct bio *bio, int wmem_available,
		struct bvec_iter *iter_scan)
{
	struct bio_vec bvec;
	int chunk = 0;

	/* Always include at least one bvec, even when wmem_available <= 0 (the
	 * socket's send queue is full). Otherwise we would emit a 0-byte chunk
	 * header.
	 */
	do {
		bvec = bio_iter_iovec(bio, *iter_scan);
		chunk += bvec.bv_len;
		bio_advance_iter_single(bio, iter_scan, bvec.bv_len);
	} while (chunk < wmem_available && iter_scan->bi_size);

	return chunk;
}

/* The caller holds @sock as a user of @flow. */
static int dtl_send_bio_pages(struct dtl_transport *dtl_transport, struct dtl_flow *flow,
		struct socket *sock, struct bio *bio, struct bvec_iter *iter, int chunk,
		unsigned int msg_flags)
{
	struct bio_vec bvec;

	while (chunk > 0 && iter->bi_size) {
		int err;

		bvec = bio_iter_iovec(bio, *iter);
		err = _dtl_send_page(dtl_transport, flow, sock, bvec.bv_page,
				bvec.bv_offset, bvec.bv_len,
				msg_flags | (bio_iter_last(bvec, *iter) ? 0 : MSG_MORE));
		if (err)
			return err;
		chunk -= bvec.bv_len;
		bio_advance_iter_single(bio, iter, bvec.bv_len);
	}

	return 0;
}

static int dtl_send_bio(struct drbd_transport *transport, struct bio *bio,
			   unsigned int msg_flags)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct dtl_stream *stream = &dtl_transport->streams[DATA_STREAM];
	bool lb = test_bit(DTL_LOAD_BALANCE, &dtl_transport->flags);
	struct bvec_iter iter_scan = bio->bi_iter;
	struct bvec_iter iter = bio->bi_iter;
	int err;

	if (!bio_has_data(bio)) /* e.g. REQ_OP_DISCARD */
		return 0;

	do {
		struct dtl_flow *flow;
		struct socket *sock;
		struct sock *sk;
		int chunk, wmem_available;

		err = dtl_select_send_flow(dtl_transport, DATA_STREAM, &flow);
		if (err)
			goto out;

		sock = dtl_flow_get_sock(dtl_transport, flow);
		if (!sock) {
			err = -ECONNRESET;
			goto out;
		}

		sk = sock->sk;
		wmem_available = READ_ONCE(sk->sk_sndbuf) - READ_ONCE(sk->sk_wmem_queued);

		if (lb && dtl_exceeds_wmem_available(iter.bi_size, wmem_available)) {
			chunk = dtl_bio_chunk_size_available(bio, wmem_available, &iter_scan);
		} else {
			chunk = iter.bi_size;
		}

		err = 0;
		if (lb) {
			struct dtl_header header;

			header.sequence = cpu_to_be32(stream->send_sequence++);
			header.bytes = cpu_to_be32(chunk);
			err = _dtl_send(dtl_transport, flow, sock, &header, sizeof(header),
					MSG_MORE);
		}

		if (err >= 0)
			err = dtl_send_bio_pages(dtl_transport, flow, sock, bio, &iter, chunk,
						 msg_flags);

		dtl_flow_put_sock(dtl_transport, flow);

		if (err < 0)
			goto out;
	} while (iter.bi_size);
out:
	return err;
}

static bool dtl_hint(struct drbd_transport *transport, enum drbd_stream stream,
		enum drbd_tr_hints hint)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct drbd_path *drbd_path;

	for_each_path_ref(drbd_path, transport) {
		struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
		struct dtl_flow *flow = &path->flow[stream];
		struct socket *sock = dtl_flow_get_sock(dtl_transport, flow);

		if (!sock)
			continue;

		switch (hint) {
		case CORK:
			tcp_sock_set_cork(sock->sk, true);
			break;
		case UNCORK:
			tcp_sock_set_cork(sock->sk, false);
			break;
		case NODELAY:
			tcp_sock_set_nodelay(sock->sk);
			break;
		case NOSPACE:
			sk_set_nospace(sock->sk);
			break;
		case QUICKACK:
			tcp_sock_set_quickack(sock->sk, 2);
			break;
		}

		dtl_flow_put_sock(dtl_transport, flow);
	}

	return true;
}

static void dtl_debugfs_show_stream(struct seq_file *m, struct socket *sock)
{
	struct sock *sk = sock->sk;
	struct tcp_sock *tp = tcp_sk(sk);

	seq_printf(m, "unread receive buffer: %u Byte\n",
		   tp->rcv_nxt - tp->copied_seq);
	seq_printf(m, "unacked send buffer: %u Byte\n",
		   tp->write_seq - tp->snd_una);
	seq_printf(m, "send buffer size: %u Byte\n", sk->sk_sndbuf);
	seq_printf(m, "send buffer used: %u Byte\n", sk->sk_wmem_queued);
}

static void dtl_debugfs_show(struct drbd_transport *transport, struct seq_file *m)
{
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct drbd_path *drbd_path;

	/* BUMP me if you change the file format/content/presentation */
	seq_printf(m, "v: %u\n\n", 0);

	rcu_read_lock();
	list_for_each_entry_rcu(drbd_path, &transport->paths, list) {
		enum drbd_stream i;

		seq_printf(m, "%pISpc - %pISpc:\n",
			   &drbd_path->my_addr,
			   &drbd_path->peer_addr);

		for (i = DATA_STREAM; i <= CONTROL_STREAM ; i++) {
			struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
			struct dtl_flow *flow = &path->flow[i];
			struct socket *sock = dtl_flow_get_sock(dtl_transport, flow);

			if (!sock)
				continue;
			seq_printf(m, "%s stream\n", i == DATA_STREAM ? "data" : "control");
			dtl_debugfs_show_stream(m, sock);
			dtl_flow_put_sock(dtl_transport, flow);
		}
		seq_puts(m, "\n");
	}
	rcu_read_unlock();
}

static int dtl_add_path(struct drbd_path *drbd_path)
{
	struct drbd_transport *transport = drbd_path->transport;
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);
	bool active = test_bit(DTL_CONNECTING, &dtl_transport->flags);
	enum drbd_stream i;
	int err;

	for (i = DATA_STREAM; i <= CONTROL_STREAM ; i++)
		path->flow[i].stream_nr = i;

	clear_bit(TR_ESTABLISHED, &drbd_path->flags);

	err = dtl_path_adjust_listener(path, active);
	if (!err && active)
		mod_delayed_work(system_wq, &dtl_transport->connect_work, 1);

	return err;
}

static bool dtl_may_remove_path(struct drbd_path *drbd_path)
{
	struct drbd_transport *transport = drbd_path->transport;
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	int connected = atomic_read(&dtl_transport->connected_paths);

	return connected > 1 ||
		(connected == 1 && !test_bit(TR_ESTABLISHED, &drbd_path->flags));
}

static void dtl_remove_path(struct drbd_path *drbd_path)
{
	struct drbd_transport *transport = drbd_path->transport;
	struct dtl_transport *dtl_transport =
		container_of(transport, struct dtl_transport, transport);
	struct dtl_path *path = container_of(drbd_path, struct dtl_path, path);

	if (test_bit(TR_ESTABLISHED, &drbd_path->flags)) {
		enum drbd_stream i;
		long timeout = HZ * 5;
		struct drbd_net_conf *nc;
		bool timed_out;

		/* Send a FIN on both streams and let dtl_check_graceful_shutdown()
		 * clear TR_ESTABLISHED once the peer closed and all data was drained.
		 * Setting DTL_ACTIVE_SHUT_DOWN first keeps dtl_connect_work_fn() from
		 * freeing these sockets concurrently; they may still have been freed
		 * before the bit was set (e.g. a peer reset), so check for NULL.
		 */
		set_bit(DTL_ACTIVE_SHUT_DOWN, &path->flags);

		drbd_transport_lock(transport);
		for (i = DATA_STREAM; i <= CONTROL_STREAM; i++) {
			struct dtl_flow *flow = &path->flow[i];
			struct socket *sock = dtl_flow_get_sock(dtl_transport, flow);

			if (sock) {
				kernel_sock_shutdown(sock, SHUT_WR);
				dtl_flow_put_sock(dtl_transport, flow);
			}
		}
		drbd_transport_unlock(transport);

		/* 10 times the ping timeout for the peer to close its end. */
		rcu_read_lock();
		nc = rcu_dereference(transport->net_conf);
		if (nc)
			timeout = nc->ping_timeo * HZ;
		rcu_read_unlock();

		wait_event_timeout(dtl_transport->connected_paths_change,
				   !test_bit(TR_ESTABLISHED, &drbd_path->flags), timeout);

		timed_out = test_bit(TR_ESTABLISHED, &drbd_path->flags);
		if (timed_out)
			tr_warn(transport, "graceful path removal timed out, closing anyway\n");

		/* Keep DTL_ACTIVE_SHUT_DOWN set so that connect_work_fn and
		 * accept_work_fn will not assign new sockets to this path.
		 */
		clear_bit(DTL_PASSIVE_SHUT_DOWN_DATA, &path->flags);
		clear_bit(DTL_PASSIVE_SHUT_DOWN_CONTROL, &path->flags);
		clear_bit(DTL_REESTABLISH_PATH, &path->flags);
		drbd_path_event(transport, drbd_path);
		mutex_lock(&dtl_transport->sockets_mutex);
		dtl_socket_free(transport, &path->flow[DATA_STREAM]);
		dtl_socket_free(transport, &path->flow[CONTROL_STREAM]);
		mutex_unlock(&dtl_transport->sockets_mutex);
		if (timed_out && test_and_clear_bit(TR_ESTABLISHED, &drbd_path->flags)) {
			atomic_dec(&dtl_transport->connected_paths);
			drbd_path_event(transport, drbd_path);
		}
		drbd_path->flags = 0; /* clear TR_ESTABLISHED (may already be cleared) */
	}

	drbd_put_listener(drbd_path);
}

static int __init dtl_initialize(void)
{
	return drbd_register_transport_class(&dtl_transport_class,
					     DRBD_TRANSPORT_API_VERSION,
					     sizeof(struct drbd_transport));
}

static void __exit dtl_cleanup(void)
{
	drbd_unregister_transport_class(&dtl_transport_class);
}

module_init(dtl_initialize)
module_exit(dtl_cleanup)
