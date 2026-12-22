@@
@@
- #include <linux/tls.h>

@@
@@
- #include <net/handshake.h>

@@
@@
- #include <net/tls.h>

@@
@@
- #include <net/tls_prot.h>

@@
identifier msg;
@@
- if (IS_ENABLED(CONFIG_BLK_DEV_DRBD_TCP_TLS) && msg.msg_controllen != ...) { ... }

@@
typedef gfp_t;
@@
- typedef int (*tls_hello_func)(const struct tls_handshake_args *, gfp_t);

@@
@@
- struct tls_handshake_wait { ... };

@@
@@
- static void tls_handshake_done(...) { ... }

@@
@@
- static int tls_init_hello(...) { ... }

@@
@@
- static int tls_wait_hello(...) { ... }

@@
@@
- static void tls_cancel_hello(...) { ... }

@@
expression w;
@@
- tls_cancel_hello(w);

@@
@@
- static void dtt_control_data_ready_work(...) { ... }

@@
expression s;
@@
- if (IS_ENABLED(CONFIG_BLK_DEV_DRBD_TCP_TLS))
-	tls_handshake_cancel(s);

@ exists @
identifier csocket_tls_wait = csocket_tls_wait;
identifier dsocket_tls_wait = dsocket_tls_wait;
identifier tls = tls;
@@
  dtt_connect(...) {
  	...
- 	struct tls_handshake_wait csocket_tls_wait = { ... };
- 	struct tls_handshake_wait dsocket_tls_wait = { ... };
  	...
  	if (tls) {
- 		...
+ 		err = -ENOTSUPP;
+ 		goto out;
  	}
  	...
  }

@@
identifier transport, new_net_conf, ret;
@@
  dtt_net_conf_change(struct drbd_transport *transport, struct drbd_net_conf *new_net_conf) {
  	...
  	int ret;
  	...
  	rcu_read_unlock();

+ 	if (new_net_conf->tls) {
+ 		tr_warn(transport, "kernel does not support kTLS\n");
+ 		ret = -EINVAL;
+ 		goto end;
+ 	}
  	...
  }

@@
declarer MODULE_SOFTDEP;
@@
- MODULE_SOFTDEP("post: handshake");
