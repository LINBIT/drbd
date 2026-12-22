/* SPDX-License-Identifier: GPL-2.0-only */
/*
  drbd_config.h
  DRBD's compile time configuration.
*/

#ifndef DRBD_CONFIG_H
#define DRBD_CONFIG_H

#include <drbd_protocol.h>

const char *drbd_buildtag(void);

#define REL_VERSION "9.3.5"
#define PRO_VERSION_MIN 118 /* 9.0.26 */
#define PRO_VERSION_MAX 125

#define PRO_FEATURES (DRBD_FF_TRIM | DRBD_FF_THIN_RESYNC | DRBD_FF_WSAME | DRBD_FF_WZEROES | \
		      DRBD_FF_RESYNC_DAGTAG | \
		      DRBD_FF_2PC_V2 | DRBD_FF_RS_SKIP_UUID | \
		      DRBD_FF_RESYNC_WITHOUT_REPLICATION | \
		      DRBD_FF_BM_BLOCK_SHIFT |\
		      DRBD_FF_RECONCILE_RECONNECT | DRBD_FF_WRITE_POSTPONE | \
		      DRBD_FF_RECONCILE_PRIMARY | DRBD_FF_2PC_V3)

#define PRO_VERSION_8_MIN 86
#define PRO_VERSION_8_MAX 101

/* We support two ranges of DRBD protocol version:
 *  86-101: accepted DRBD 8 protocol versions as "rolling upgrade" path
 * 102-109: never defined
 * 110-117: _rejected_ because of bugs in the backward compat path
 *	in more recent DRBD versions.  That is 9.0.0 to 9.0.25 inclusive.
 *	"Rolling" upgrade path for those versions:
 *	first upgrade to 9.0.latest, then connect to 9.1/9.2 or later.
 * 118-PRO_VERSION_MAX: accepted DRBD 9 protocol versions.
 *   125: P_UUIDS110 carries UUID_FLAG_BITMAP_AUTHORITATIVE, and standing
 *	out-of-sync bits at equal current UUIDs are reconciled by it.
 *
 * Note that we also reject connections with protocol version 121 and feature
 * DRBD_FF_RESYNC_DAGTAG.
 */

/* Features supported in meta data format. */
#define DRBD_MD_FEATURES (DRBD_MDFF_DIVERGENCE_BITMAP | DRBD_MDFF_BITMAP_AUTHORITATIVE | \
			  DRBD_MDFF_CBT | DRBD_MDFF_HISTORY_ORDERED)

#endif
