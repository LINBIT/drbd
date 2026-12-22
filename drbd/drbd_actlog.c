// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2003-2008, LINBIT Information Technologies GmbH.
 * Copyright (C) 2003-2008, Philipp Reisner <philipp.reisner@linbit.com>.
 * Copyright (C) 2003-2008, Lars Ellenberg <lars.ellenberg@linbit.com>.
 * Copyright (C) 2008, LINBIT HA-Solutions GmbH.
 */

#include <linux/slab.h>
#include <linux/crc32c.h>
#include <linux/drbd.h>
#include <linux/dynamic_debug.h>
#include "drbd_int.h"
#include "drbd_meta_data.h"
#include "drbd_dax_pmem.h"

void *drbd_md_get_buffer(struct drbd_device *device, const char *intent)
{
	int r;
	long t;
	unsigned long t0 = jiffies;
	unsigned int warn_s = 10;

	for (;;) {
		t = wait_event_timeout(device->misc_wait,
				(r = atomic_cmpxchg(&device->md_io.in_use, 0, 1)) == 0 ||
				device->disk_state[NOW] <= D_FAILED,
				HZ * warn_s);

		if (r == 0)
			break;

		if (t != 0) {
			drbd_err(device, "Failed to get md_buffer for %s: disk state %s\n",
				 intent, drbd_disk_str(device->disk_state[NOW]));
			return NULL;
		}

		/* r != 0, t == 0: still in use, hit the timeout above.
		 * Warn, but keep trying.
		 */
		drbd_err(device, "Waited %lds on md_buffer for %s; in use by %s; still trying...\n",
			 (jiffies - t0 + HZ-1)/HZ, intent, device->md_io.current_use);
		/* reduce warn frequency */
		warn_s = max(30U, warn_s + 10);
	}

	device->md_io.current_use = intent;
	device->md_io.start_jif = jiffies;
	device->md_io.submit_jif = device->md_io.start_jif - 1;
	return page_address(device->md_io.page);
}

void drbd_md_put_buffer(struct drbd_device *device)
{
	if (atomic_dec_and_test(&device->md_io.in_use))
		wake_up(&device->misc_wait);
}

/* disk-timeout in jiffies, MAX_SCHEDULE_TIMEOUT if it is not set */
long drbd_disk_timeout(struct drbd_backing_dev *bdev)
{
	long dt;

	rcu_read_lock();
	dt = rcu_dereference(bdev->disk_conf)->disk_timeout;
	rcu_read_unlock();
	dt = dt * HZ / 10;
	if (dt == 0)
		dt = MAX_SCHEDULE_TIMEOUT;

	return dt;
}

void wait_until_done_or_force_detached(struct drbd_device *device, struct drbd_backing_dev *bdev,
				       unsigned int *done)
{
	long dt = drbd_disk_timeout(bdev);

	dt = wait_event_timeout(device->misc_wait,
			*done ||
			test_bit(FORCE_DETACH, &device->flags) ||
			test_bit(ABORT_MDIO, &device->flags),
			dt);

	if (dt == 0) {
		drbd_err(device, "meta-data IO operation timed out\n");
		drbd_handle_io_error(device, DRBD_FORCE_DETACH);
	}
}

static int _drbd_md_sync_page_io(struct drbd_device *device,
				 struct drbd_backing_dev *bdev,
				 sector_t sector, enum req_op op)
{
	struct bio *bio;
	/* we do all our meta data IO in aligned 4k blocks. */
	const int size = 4096;
	int err;
	blk_opf_t op_flags = 0;

	if ((op == REQ_OP_WRITE) && !test_bit(MD_NO_FUA, &device->flags))
		op_flags |= REQ_FUA | REQ_PREFLUSH;
	op_flags |= REQ_META | REQ_SYNC;

	device->md_io.done = 0;
	device->md_io.error = -ENODEV;

	bio = bio_alloc_bioset(bdev->md_bdev, 1, op | op_flags,
		GFP_NOIO, &drbd_md_io_bio_set);
	bio->bi_iter.bi_sector = sector;
	err = -EIO;
	if (bio_add_page(bio, device->md_io.page, size, 0) != size)
		goto out;
	bio->bi_private = device;
	bio->bi_end_io = drbd_md_endio;

	if (op != REQ_OP_WRITE && device->disk_state[NOW] == D_DISKLESS && device->ldev == NULL)
		/* special case, drbd_md_read() during drbd_nl_attach_doit(): no get_ldev */
		;
	else if (!get_ldev_if_state(device, D_ATTACHING)) {
		/* Corresponding put_ldev in drbd_md_endio() */
		drbd_err(device, "ASSERT FAILED: get_ldev_if_state() == 1 in _drbd_md_sync_page_io()\n");
		err = -ENODEV;
		goto out;
	}

	bio_get(bio); /* one bio_put() is in the completion handler */
	atomic_inc(&device->md_io.in_use); /* drbd_md_put_buffer() is in the completion handler */
	device->md_io.submit_jif = jiffies;
	if (drbd_insert_fault(device, (op == REQ_OP_WRITE) ? DRBD_FAULT_MD_WR : DRBD_FAULT_MD_RD)) {
		bio->bi_status = BLK_STS_IOERR;
		bio_endio(bio);
	} else {
		submit_bio(bio);
	}
	wait_until_done_or_force_detached(device, bdev, &device->md_io.done);
	err = device->md_io.error;
 out:
	bio_put(bio);
	return err;
}

/* Flush the volatile cache of the backing device. The caller holds the meta
 * data buffer; the wait ends on disk-timeout or force-detach as for meta data IO.
 */
int drbd_md_flush_backing_dev(struct drbd_device *device)
{
	struct drbd_backing_dev *bdev = device->ldev;
	struct bio *bio;
	unsigned int seq;
	int err;

	if (!get_ldev_if_state(device, D_ATTACHING))
		return -ENODEV;

	device->md_io.done = 0;
	device->md_io.error = -ENODEV;

	bio = bio_alloc_bioset(bdev->backing_bdev, 0, REQ_OP_WRITE | REQ_PREFLUSH,
			       GFP_NOIO, &drbd_md_io_bio_set);
	atomic_inc(&device->md_io.in_use);
	device->md_io.submit_jif = jiffies;
	bio->bi_private = device;
	bio->bi_end_io = drbd_md_endio;
	seq = atomic_inc_return(&device->bdev_flush_submitted);
	submit_bio(bio);
	wait_until_done_or_force_detached(device, bdev, &device->md_io.done);
	err = device->md_io.error;
	if (!err)
		drbd_bdev_flush_done(device, seq);
	/* ldev_ref_transfer: drbd_md_endio() does put_ldev() and drbd_md_put_buffer() */
	return err;
}

int drbd_md_sync_page_io(struct drbd_device *device, struct drbd_backing_dev *bdev,
			 sector_t sector, enum req_op op)
{
	int err;

	D_ASSERT(device, atomic_read(&device->md_io.in_use) == 1);

	if (!bdev->md_bdev) {
		drbd_err_ratelimit(device, "bdev->md_bdev==NULL\n");
		return -EIO;
	}

	dynamic_drbd_dbg(device, "meta_data io: %s [%d]:%s(,%llus,%s) %pS\n",
	     current->comm, current->pid, __func__,
	     (unsigned long long)sector, (op == REQ_OP_WRITE) ? "WRITE" : "READ",
	     (void *)_RET_IP_);

	if (sector < drbd_md_first_sector(bdev) ||
	    sector + 7 > drbd_md_last_sector(bdev))
		drbd_alert(device, "%s [%d]:%s(,%llus,%s) out of range md access!\n",
		     current->comm, current->pid, __func__,
		     (unsigned long long)sector,
		     (op == REQ_OP_WRITE) ? "WRITE" : "READ");

	err = _drbd_md_sync_page_io(device, bdev, sector, op);
	if (err) {
		drbd_err(device, "drbd_md_sync_page_io(,%llus,%s) failed with error %d\n",
		    (unsigned long long)sector,
		    (op == REQ_OP_WRITE) ? "WRITE" : "READ", err);
	}
	return err;
}

bool drbd_al_active(struct drbd_device *device, sector_t sector, unsigned int size)
{
	unsigned int first = sector >> (AL_EXTENT_SHIFT-9);
	unsigned int last = size == 0 ? first : (sector + (size >> 9) - 1) >> (AL_EXTENT_SHIFT-9);
	unsigned int enr;
	bool active = false;

	spin_lock_irq(&device->al_lock);
	for (enr = first; enr <= last; enr++) {
		struct lc_element *al_ext;

		al_ext = lc_find(device->act_log, enr);
		if (al_ext && al_ext->refcnt > 0) {
			active = true;
			break;
		}
	}
	spin_unlock_irq(&device->al_lock);

	return active;
}

/* Writes to an evicted extent must be stable before the transaction is.
 * With the meta data on the same disk, the PREFLUSH of the meta data write does that.
 */
static bool al_needs_backing_flush(struct drbd_device *device)
{
	struct drbd_backing_dev *bdev = device->ldev;

	if (device->resource->write_ordering < WO_BDEV_FLUSH)
		return false;
	return bdev->md_bdev->bd_disk != bdev->backing_bdev->bd_disk ||
		test_bit(MD_NO_FUA, &device->flags);
}

static
struct lc_element *_al_get_nonblock(struct drbd_device *device, unsigned int enr)
{
	struct lc_element *al_ext;

	spin_lock_irq(&device->al_lock);
	al_ext = lc_try_get(device->act_log, enr);
	spin_unlock_irq(&device->al_lock);

	return al_ext;
}

#if IS_ENABLED(CONFIG_DRBD_DAX)
static bool
drbd_dax_begin_io_fp(struct drbd_device *device, unsigned int first, unsigned int last)
{
	/* The slow path flushes before it persists an eviction */
	bool may_evict = !al_needs_backing_flush(device);
	struct lru_cache *al;
	struct lc_element *al_ext;
	unsigned long flags;
	unsigned int enr;
	bool committed = false;
	bool wake = false;

	/*
	 * Hold al_lock from lc_get() to the commit, so that no one commits
	 * our change without writing its slot, and we commit no one else's
	 * without writing theirs. Commit each extent before getting the next:
	 * lc_put() on the abort path needs committed elements.
	 */
	spin_lock_irqsave(&device->al_lock, flags);
	al = device->act_log;
	for (enr = first; enr <= last; enr++) {
		al_ext = may_evict ? lc_get(al, enr) : lc_try_get(al, enr);
		if (!al_ext)
			goto abort;

		if (al_ext->lc_number != al_ext->lc_new_number) {
			drbd_dax_al_commit_locked(device);
			committed = true;
		}
	}
	spin_unlock_irqrestore(&device->al_lock, flags);
	if (committed)
		wake_up(&device->al_wait);
	return true;
abort:
	while (enr-- > first) {
		al_ext = lc_find(al, enr);
		wake |= lc_put(al, al_ext) == 0;
	}
	spin_unlock_irqrestore(&device->al_lock, flags);
	if (wake || committed)
		wake_up(&device->al_wait);
	return false;
}
#else
static bool
drbd_dax_begin_io_fp(struct drbd_device *device, unsigned int first, unsigned int last)
{
	return false;
}
#endif

bool drbd_al_begin_io_fastpath(struct drbd_device *device, struct drbd_interval *i)
{
	/* for bios crossing activity log extent boundaries,
	 * we may need to activate two extents in one go */
	unsigned int first = i->sector >> (AL_EXTENT_SHIFT-9);
	unsigned int last = i->size == 0 ? first :
		(i->sector + (i->size >> 9) - 1) >> (AL_EXTENT_SHIFT-9);

	D_ASSERT(device, first <= last);
	D_ASSERT(device, atomic_read(&device->local_cnt) > 0);

	if (drbd_md_dax_active(device->ldev))
		return drbd_dax_begin_io_fp(device, first, last);

	/* FIXME figure out a fast path for bios crossing AL extent boundaries */
	if (first != last)
		return false;

	if (test_bit(AL_ENABLE_PENDING, &device->flags))
		return false;

	return _al_get_nonblock(device, first) != NULL;
}

#if AL_EXTENT_SHIFT > 27
/* Condition used to be:
 * (PAGE_SHIFT + 3) < (AL_EXTENT_SHIFT - BM_BLOCK_SHIFT)
 * """
 * Currently BM_BLOCK_SHIFT and AL_EXTENT_SHIFT
 * are still coupled, or assume too much about their relation.
 * Code below will not work if this is violated.
 * """
 *
 * We want configurable bitmap granularity now.
 * We only allow bytes per bit >= 4k, though: BM_BLOCK_SHIFT >= 12,
 * increasing it will only make the right side smaller,
 * not changing the boolean result.
 * PAGE_SHIFT is 12 or larger (may be 14,16,18 for some architectures).
 * That will increase the left side, so won't change the boolean result.
 *
 * Unfortunately I don't remember the specifics of which simplifications
 * below this is supposed to protect.
 * But assuming it is still relevant,
 * we keep AL_EXTENT_SHIFT at 22, and must not increase it above 27
 * without proving the code below to still work.
 */
# error FIXME
#endif

static unsigned long al_extent_to_bm_bit(const struct drbd_bitmap *bm, unsigned int al_enr)
{
	return (unsigned long)al_enr << (AL_EXTENT_SHIFT - bm->bm_block_shift);
}

static sector_t al_tr_number_to_on_disk_sector(struct drbd_device *device)
{
	const unsigned int stripes = device->ldev->md.al_stripes;
	const unsigned int stripe_size_4kB = device->ldev->md.al_stripe_size_4k;

	/* transaction number, modulo on-disk ring buffer wrap around */
	unsigned int t = device->al_tr_number % (device->ldev->md.al_size_4k);

	/* ... to aligned 4k on disk block */
	t = ((t % stripes) * stripe_size_4kB) + t/stripes;

	/* ... to 512 byte sector in activity log */
	t *= 8;

	/* ... plus offset to the on disk position */
	return device->ldev->md.md_offset + device->ldev->md.al_offset + t;
}

static int __al_write_transaction(struct drbd_device *device, struct al_transaction_on_disk *buffer)
{
	struct drbd_bitmap *bm = device->bitmap;
	struct lc_element *e;
	sector_t sector;
	int i, mx;
	unsigned int extent_nr;
	unsigned int crc = 0;
	bool evicts_unflushed = false;
	unsigned int flushed;
	int err = 0;
	ktime_var_for_accounting(start_kt);

	memset(buffer, 0, sizeof(*buffer));
	buffer->magic = cpu_to_be32(DRBD_AL_MAGIC);
	buffer->tr_number = cpu_to_be32(device->al_tr_number);

	i = 0;

	drbd_bm_reset_al_hints(device);
	flushed = atomic_read(&device->bdev_flush_completed);

	/* Even though no one can start to change this list
	 * once we set the LC_LOCKED -- from drbd_al_begin_io(),
	 * lc_try_lock_for_transaction() --, someone may still
	 * be in the process of changing it. */
	spin_lock_irq(&device->al_lock);
	list_for_each_entry(e, &device->act_log->to_be_changed, list) {
		if (i == AL_UPDATES_PER_TRANSACTION) {
			i++;
			break;
		}
		buffer->update_slot_nr[i] = cpu_to_be16(e->lc_index);
		buffer->update_extent_nr[i] = cpu_to_be32(e->lc_new_number);
		if (e->lc_number != LC_FREE) {
			unsigned long start, end;

			start = al_extent_to_bm_bit(bm, e->lc_number);
			end = al_extent_to_bm_bit(bm, e->lc_number + 1) - 1;
			drbd_bm_mark_range_for_writeout(device, start, end);
			if (!flush_seq_before(to_al_extent(e)->flush_seq, flushed))
				evicts_unflushed = true;
		}
		i++;
	}
	spin_unlock_irq(&device->al_lock);
	BUG_ON(i > AL_UPDATES_PER_TRANSACTION);

	buffer->n_updates = cpu_to_be16(i);
	for ( ; i < AL_UPDATES_PER_TRANSACTION; i++) {
		buffer->update_slot_nr[i] = cpu_to_be16(-1);
		buffer->update_extent_nr[i] = cpu_to_be32(LC_FREE);
	}

	buffer->context_size = cpu_to_be16(device->act_log->nr_elements);
	buffer->context_start_slot_nr = cpu_to_be16(device->al_tr_cycle);

	mx = min_t(int, AL_CONTEXT_PER_TRANSACTION,
		   device->act_log->nr_elements - device->al_tr_cycle);
	for (i = 0; i < mx; i++) {
		unsigned int idx = device->al_tr_cycle + i;

		extent_nr = lc_element_by_index(device->act_log, idx)->lc_number;
		buffer->context[i] = cpu_to_be32(extent_nr);
	}
	for (; i < AL_CONTEXT_PER_TRANSACTION; i++)
		buffer->context[i] = cpu_to_be32(LC_FREE);

	device->al_tr_cycle += AL_CONTEXT_PER_TRANSACTION;
	if (device->al_tr_cycle >= device->act_log->nr_elements)
		device->al_tr_cycle = 0;

	sector = al_tr_number_to_on_disk_sector(device);

	crc = crc32c(0, buffer, 4096);
	buffer->crc32c = cpu_to_be32(crc);

	ktime_aggregate_delta(device, start_kt, al_before_bm_write_hinted_kt);
	err = drbd_bm_write_hinted(device);
	if (!err) {
		ktime_aggregate_delta(device, start_kt, al_mid_kt);
		if (evicts_unflushed && al_needs_backing_flush(device) &&
		    drbd_md_flush_backing_dev(device)) {
			/* a device without a volatile cache completes a flush successfully */
			err = -EIO;
			drbd_handle_io_error(device, DRBD_WRITE_ERROR);
		} else if (drbd_md_sync_page_io(device, device->ldev, sector, REQ_OP_WRITE)) {
			err = -EIO;
			drbd_handle_io_error(device, DRBD_META_IO_ERROR);
		} else {
			device->al_tr_number++;
			device->al_writ_cnt++;
			device->al_histogram[min_t(unsigned int,
					device->act_log->pending_changes,
					AL_UPDATES_PER_TRANSACTION)]++;
		}
		ktime_aggregate_delta(device, start_kt, al_after_sync_page_kt);
	}

	return err;
}

static int al_write_transaction(struct drbd_device *device)
{
	struct al_transaction_on_disk *buffer;
	int err;

	if (!get_ldev(device)) {
		drbd_err(device, "disk is %s, cannot start al transaction\n",
			drbd_disk_str(device->disk_state[NOW]));
		return -EIO;
	}

	/* The bitmap write may have failed, causing a state change. */
	if (device->disk_state[NOW] < D_INCONSISTENT) {
		drbd_err(device,
			"disk is %s, cannot write al transaction\n",
			drbd_disk_str(device->disk_state[NOW]));
		put_ldev(device);
		return -EIO;
	}

	/* protects md_io_buffer, al_tr_cycle, ... */
	buffer = drbd_md_get_buffer(device, __func__);
	if (!buffer) {
		drbd_err(device, "disk failed while waiting for md_io buffer\n");
		put_ldev(device);
		return -ENODEV;
	}

	err = __al_write_transaction(device, buffer);

	drbd_md_put_buffer(device);
	put_ldev(device);

	return err;
}

bool drbd_al_try_lock(struct drbd_device *device)
{
	bool locked;

	spin_lock_irq(&device->al_lock);
	locked = lc_try_lock(device->act_log);
	spin_unlock_irq(&device->al_lock);

	return locked;
}

bool drbd_al_try_lock_for_transaction(struct drbd_device *device)
{
	bool locked;

	spin_lock_irq(&device->al_lock);
	locked = lc_try_lock_for_transaction(device->act_log);
	spin_unlock_irq(&device->al_lock);

	return locked;
}

/* While AL updates were off, extents became active without a transaction, and
 * evicted extents left their bitmap pages unwritten. Put both on disk.
 */
static bool al_enable_updates(struct drbd_device *device)
{
	struct lru_cache *al = device->act_log;
	bool enable;
	int i, n = 0;

	for (i = 0; i < al->nr_elements; i++) {
		if (lc_element_by_index(al, i)->lc_number != LC_FREE) {
			n = DIV_ROUND_UP(al->nr_elements, AL_CONTEXT_PER_TRANSACTION);
			break;
		}
	}

	if (drbd_bm_write_copy_pages(device, NULL))
		return false;
	for (i = 0; i < n; i++) {
		if (al_write_transaction(device))
			return false;
	}
	/* The AL lock serializes against the other md.flags writers; the read
	 * lock against the write-back in finish_state_change().
	 */
	read_lock_irq(&device->resource->state_rwlock);
	enable = test_and_clear_bit(AL_ENABLE_PENDING, &device->flags);
	if (enable)
		device->ldev->md.flags &= ~MDF_AL_DISABLED;
	read_unlock_irq(&device->resource->state_rwlock);
	if (enable)
		drbd_md_sync(device);
	return n > 0;
}

static bool al_evicts_unflushed(struct drbd_device *device)
{
	unsigned int flushed = atomic_read(&device->bdev_flush_completed);
	struct lc_element *e;
	bool evicts = false;

	spin_lock_irq(&device->al_lock);
	list_for_each_entry(e, &device->act_log->to_be_changed, list) {
		if (e->lc_number != LC_FREE &&
		    !flush_seq_before(to_al_extent(e)->flush_seq, flushed)) {
			evicts = true;
			break;
		}
	}
	spin_unlock_irq(&device->al_lock);
	return evicts;
}

static int al_flush_backing_dev(struct drbd_device *device)
{
	int err;

	if (!drbd_md_get_buffer(device, __func__))
		return -ENODEV;
	err = drbd_md_flush_backing_dev(device);
	drbd_md_put_buffer(device);
	return err;
}

/* An AL slot on pmem is stable as soon as it is updated, so flush the
 * backing device before an update evicts an extent. The transaction lock
 * keeps others from adding changes that the flush would not cover.
 */
static void dax_al_commit_flushed(struct drbd_device *device)
{
	bool locked = false;

	wait_event(device->al_wait,
		   device->act_log->pending_changes == 0 ||
		   (locked = drbd_al_try_lock_for_transaction(device)));
	if (!locked)
		return;

	if (al_evicts_unflushed(device) && al_flush_backing_dev(device)) {
		drbd_handle_io_error(device, DRBD_WRITE_ERROR);
		spin_lock_irq(&device->al_lock);
		lc_committed(device->act_log);
		spin_unlock_irq(&device->al_lock);
	} else {
		drbd_dax_al_begin_io_commit(device);
	}
	lc_unlock(device->act_log);
	wake_up(&device->al_wait);
}

void drbd_al_begin_io_commit(struct drbd_device *device)
{
	bool locked = false;


	if (drbd_md_dax_active(device->ldev)) {
		if (al_needs_backing_flush(device))
			dax_al_commit_flushed(device);
		else
			drbd_dax_al_begin_io_commit(device);
		return;
	}

	wait_event(device->al_wait,
			(device->act_log->pending_changes == 0 &&
			 !test_bit(AL_ENABLE_PENDING, &device->flags)) ||
			(locked = drbd_al_try_lock_for_transaction(device)));

	if (locked) {
		/* A transaction written there also carries the pending changes. */
		bool written = test_bit(AL_ENABLE_PENDING, &device->flags) &&
			       al_enable_updates(device);

		/* Double check: it may have been committed by someone else
		 * while we were waiting for the lock. */
		if (!written && device->act_log->pending_changes &&
		    !(device->ldev->md.flags & MDF_AL_DISABLED))
			al_write_transaction(device);

		if (device->act_log->pending_changes) {
			spin_lock_irq(&device->al_lock);
			/* FIXME
			if (err)
				we need an "lc_cancel" here;
			*/
			lc_committed(device->act_log);
			spin_unlock_irq(&device->al_lock);
		}
		lc_unlock(device->act_log);
		wake_up(&device->al_wait);
	}
}

/* Caller holds a reference on ldev. */
void drbd_al_enable_now(struct drbd_device *device)
{
	if (test_bit(AL_ENABLE_PENDING, &device->flags))
		drbd_al_begin_io_commit(device);
}

static bool put_actlog(struct drbd_device *device, unsigned int first, unsigned int last)
{
	struct lc_element *extent;
	unsigned long flags;
	unsigned int enr;
	bool wake = false;

	D_ASSERT(device, first <= last);
	spin_lock_irqsave(&device->al_lock, flags);
	for (enr = first; enr <= last; enr++) {
		extent = lc_find(device->act_log, enr);
		/* Yes, this masks a bug elsewhere.  However, during normal
		 * operation this is harmless, so no need to crash the kernel
		 * by the BUG_ON(refcount == 0) in lc_put().
		 */
		if (!extent || extent->refcnt == 0) {
			drbd_err(device, "al_complete_io() called on inactive extent %u\n", enr);
			continue;
		}
		to_al_extent(extent)->flush_seq = atomic_read(&device->bdev_flush_submitted);
		if (lc_put(device->act_log, extent) == 0)
			wake = true;
	}
	spin_unlock_irqrestore(&device->al_lock, flags);
	if (wake)
		wake_up(&device->al_wait);
	return wake;
}

int drbd_al_begin_io_nonblock(struct drbd_device *device, struct drbd_interval *i)
{
	/* for bios crossing activity log extent boundaries,
	 * we may need to activate two extents in one go */
	unsigned int first = i->sector >> (AL_EXTENT_SHIFT-9);
	unsigned int last = i->size == 0 ? first :
		(i->sector + (i->size >> 9) - 1) >> (AL_EXTENT_SHIFT-9);
	unsigned int enr;

	if (i->partially_in_al_next_enr) {
		D_ASSERT(device, first < i->partially_in_al_next_enr);
		D_ASSERT(device, last >= i->partially_in_al_next_enr);
		first = i->partially_in_al_next_enr;
	}

	D_ASSERT(device, first <= last);

	/* Try to checkout the refcounts. */
	for (enr = first; enr <= last; enr++) {
		struct lc_element *al_ext;

		al_ext = lc_get_cumulative(device->act_log, enr);

		if (!al_ext) {
			/* Did not work. We may have exhausted the possible
			 * changes per transaction. Or raced with someone
			 * "locking" it against changes.
			 * Remember where to continue from.
			 */
			if (enr > first)
				i->partially_in_al_next_enr = enr;
			return -ENOBUFS;
		}
	}
	return 0;
}

/* put activity log extent references corresponding to interval i, return true
 * if at least one extent is now unreferenced. */
bool drbd_al_complete_io(struct drbd_device *device, struct drbd_interval *i)
{
	/* for bios crossing activity log extent boundaries,
	 * we may need to activate two extents in one go */
	unsigned int first = i->sector >> (AL_EXTENT_SHIFT-9);
	unsigned int last = i->size == 0 ? first :
		(i->sector + (i->size >> 9) - 1) >> (AL_EXTENT_SHIFT-9);

	D_ASSERT(device, first <= last);

	return put_actlog(device, first, last);
}

static int _try_lc_del(struct drbd_device *device, struct lc_element *al_ext)
{
	int rv;

	spin_lock_irq(&device->al_lock);
	rv = (al_ext->refcnt == 0);
	if (likely(rv))
		lc_del(device->act_log, al_ext);
	spin_unlock_irq(&device->al_lock);

	return rv;
}

/**
 * drbd_al_shrink() - Removes all active extents form the activity log
 * @device:	DRBD device.
 *
 * Removes all active extents form the activity log, waiting until
 * the reference count of each entry dropped to 0 first, of course.
 *
 * You need to lock device->act_log with lc_try_lock() / lc_unlock()
 */
void drbd_al_shrink(struct drbd_device *device)
{
	struct lc_element *al_ext;
	int i;

	D_ASSERT(device, test_bit(__LC_LOCKED, &device->act_log->flags));

	for (i = 0; i < device->act_log->nr_elements; i++) {
		al_ext = lc_element_by_index(device->act_log, i);
		if (al_ext->lc_number == LC_FREE)
			continue;
		wait_event(device->al_wait, _try_lc_del(device, al_ext));
	}

	wake_up(&device->al_wait);
}

/* The on-disk activity log still names the extents that drbd_al_shrink()
 * removed. Later transactions drop them there, without evicting anything
 * from the in-memory activity log.
 */
int drbd_al_flush_after_shrink(struct drbd_device *device)
{
	if (!al_needs_backing_flush(device) || !al_flush_backing_dev(device))
		return 0;

	drbd_handle_io_error(device, DRBD_WRITE_ERROR);
	return -EIO;
}

int drbd_al_initialize(struct drbd_device *device, void *buffer)
{
	struct al_transaction_on_disk *al = buffer;
	struct drbd_md *md = &device->ldev->md;
	int al_size_4k = md->al_stripes * md->al_stripe_size_4k;
	int i;

	if (drbd_md_dax_active(device->ldev))
		return drbd_dax_al_initialize(device);

	__al_write_transaction(device, al);
	/* There may or may not have been a pending transaction. */
	spin_lock_irq(&device->al_lock);
	lc_committed(device->act_log);
	spin_unlock_irq(&device->al_lock);

	/* The rest of the transactions will have an empty "updates" list, and
	 * are written out only to provide the context, and to initialize the
	 * on-disk ring buffer. */
	for (i = 1; i < al_size_4k; i++) {
		int err = __al_write_transaction(device, al);

		if (err)
			return err;
	}
	return 0;
}

void drbd_advance_rs_marks(struct drbd_peer_device *peer_device, unsigned long still_to_go)
{
	unsigned long now;
	int next;

	/* report progress and advance marks only if we made progress */
	if (peer_device->rs_mark_left[peer_device->rs_last_mark] == still_to_go)
		return;

	/* report progress and advance marks at most once every DRBD_SYNC_MARK_STEP (3 seconds) */
	now = jiffies;
	if (!time_after_eq(now, peer_device->rs_last_progress_report_ts + DRBD_SYNC_MARK_STEP))
		return;

	/* Do not advance marks if we are "paused" */
	if (peer_device->repl_state[NOW] != L_PAUSED_SYNC_T &&
	    peer_device->repl_state[NOW] != L_PAUSED_SYNC_S) {
		next = (peer_device->rs_last_mark + 1) % DRBD_SYNC_MARKS;
		peer_device->rs_mark_time[next] = now;
		peer_device->rs_mark_left[next] = still_to_go;
		peer_device->rs_last_mark = next;
	}

	/* But still report progress even if paused. */
	peer_device->rs_last_progress_report_ts = now;
	drbd_peer_device_post_work(peer_device, RS_PROGRESS);
}

/* It is called lazy update, so don't do write-out too often. */
bool drbd_lazy_bitmap_update_due(struct drbd_peer_device *peer_device)
{
	return time_after(jiffies, peer_device->rs_last_writeout + 2*HZ);
}

static int update_sync_bits(struct drbd_peer_device *peer_device,
		unsigned long sbnr, unsigned long ebnr,
		enum update_sync_bits_mode mode)
{
	struct drbd_device *device = peer_device->device;
	unsigned long count = 0;
	int bmi = peer_device->bitmap_index;

	if (mode == RECORD_RS_FAILED)
		/* Only called from drbd_rs_failed_io(), bits
		 * supposedly still set.  Recount, maybe some
		 * of the bits have been successfully cleared
		 * by application IO meanwhile.
		 */
		count = drbd_bm_count_bits(device, bmi, sbnr, ebnr);
	else if (mode == SET_IN_SYNC)
		count = drbd_bm_clear_bits(device, bmi, sbnr, ebnr);
	else /* if (mode == SET_OUT_OF_SYNC) */
		count = drbd_bm_set_bits(device, bmi, sbnr, ebnr);

	if (count) {
		if (mode == SET_IN_SYNC) {
			unsigned long still_to_go = drbd_bm_total_weight(peer_device);

			drbd_advance_rs_marks(peer_device, still_to_go);

			if (drbd_lazy_bitmap_update_due(peer_device))
				drbd_peer_device_post_work(peer_device, RS_LAZY_BM_WRITE);

			if (peer_device->connection->agreed_pro_version <= 95 &&
					still_to_go <= peer_device->rs_failed &&
					is_sync_source_state(peer_device, NOW))
				drbd_peer_device_post_work(peer_device, RS_DONE);
		} else if (mode == RECORD_RS_FAILED) {
			peer_device->rs_failed += count;
		} else /* if (mode == SET_OUT_OF_SYNC) */ {
			enum drbd_repl_state repl_state = peer_device->repl_state[NOW];

			if (repl_state >= L_SYNC_SOURCE && repl_state <= L_PAUSED_SYNC_T)
				peer_device->rs_total += count;
		}
		wake_up(&device->al_wait);
	}
	return count;
}

/* Record that the bits toward this slot were set for blocks the peer lacks.
 * drbd_md_slot_emptied() clears this once the slot holds no bits.
 */
static void bitmap_slot_authoritative(struct drbd_device *device, int node_id)
{
	struct drbd_peer_md *peer_md = &device->ldev->md.peers[node_id];

	if (!test_and_set_bit(__MDF_PEER_BITMAP_AUTHORITATIVE, &peer_md->flags))
		drbd_md_mark_dirty(device);
}

/* Record which node's resync set placeholder bits in this slot. They are
 * retired by that node's P_PEERS_IN_SYNC; while it is reachable, the slot does
 * not decide a reconcile.
 */
static void bitmap_slot_placeholder(struct drbd_device *device, int node_id, int src_node_id)
{
	struct drbd_peer_md *peer_md = &device->ldev->md.peers[node_id];

	if (src_node_id < 0 || src_node_id == node_id)
		return;
	peer_md->placeholder_src |= NODE_MASK(src_node_id);
}

static int node_id_by_bitmap_index(struct drbd_device *device, int bitmap_index)
{
	struct drbd_peer_md *peer_md = device->ldev->md.peers;
	int node_id;

	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++)
		if (peer_md[node_id].bitmap_index == bitmap_index)
			return node_id;
	return -1;
}

/* Change bits corresponding to the piece of storage in question:
 * size byte of data starting from sector.
 * Only clear bits for fully affected _aligned_ BM_BLOCK_SIZE blocks.
 * Set bits even for partially affected blocks.
 *
 * called by worker on L_SYNC_TARGET and receiver on SyncSource.
 *
 */
int __drbd_change_sync(struct drbd_peer_device *peer_device, sector_t sector, int size,
		enum update_sync_bits_mode mode)
{
	/* Is called from worker and receiver context _only_ */
	struct drbd_device *device = peer_device->device;
	struct drbd_bitmap *bm;
	unsigned long sbnr, ebnr, lbnr;
	unsigned long count = 0;
	sector_t esector, nr_sectors;

	/* This would be an empty REQ_OP_FLUSH, be silent. */
	if ((mode == SET_OUT_OF_SYNC) && size == 0)
		return 0;

	if (peer_device->bitmap_index == -1) /* no bitmap... */
		return 0;

	if (!get_ldev(device))
		return 0; /* no disk, no metadata, no bitmap to manipulate bits in */

	bm = device->bitmap;

	nr_sectors = get_capacity(device->vdisk);
	esector = sector + (size >> 9) - 1;

	if (!expect(peer_device, sector < nr_sectors))
		goto out;
	if (!expect(peer_device, esector < nr_sectors))
		esector = nr_sectors - 1;

	lbnr = bm_sect_to_bit(bm, nr_sectors-1);

	if (mode == SET_IN_SYNC) {
		/* Round up start sector, round down end sector.  We make sure
		 * we only clear full, aligned, BM_BLOCK_SIZE blocks. */
		if (unlikely(esector < bm_sect_per_bit(bm)-1))
			goto out;
		if (unlikely(esector == (nr_sectors-1)))
			ebnr = lbnr;
		else
			ebnr = bm_sect_to_bit(bm, esector - (bm_sect_per_bit(bm)-1));
		sbnr = bm_sect_to_bit(bm, sector + bm_sect_per_bit(bm)-1);
	} else {
		/* We set it out of sync, or record resync failure.
		 * Should not round anything here. */
		sbnr = bm_sect_to_bit(bm, sector);
		ebnr = bm_sect_to_bit(bm, esector);
	}

	count = update_sync_bits(peer_device, sbnr, ebnr, mode);
	if (count && mode == SET_OUT_OF_SYNC)
		bitmap_slot_authoritative(device, peer_device->node_id);
out:
	put_ldev(device);
	return count;
}


/**
 * __drbd_set_sync  -  Set a disk range in or out of sync
 * @device:	DRBD device
 * @sector:	start sector of disk range
 * @size:	size of disk range in bytes
 * @bits:	bit values to use by bitmap index
 * @mask:	bitmap indexes to modify (mask set)
 * @authoritative: whether the caller knows that the peers it sets out of sync
 *		lack the blocks; if not, the bitmap slots record placeholders
 * @src_node_id: for non-authoritative bits, the node whose resync data this
 *		is, or -1 if no node can retire the placeholders
 *
 * Return: a mask of the bitmap indexes which were modified.
 */
static unsigned long __drbd_set_sync(struct drbd_device *device, sector_t sector, int size,
				     unsigned long bits, unsigned long mask, bool authoritative,
				     int src_node_id)
{
	long set_start, set_end, clear_start, clear_end;
	struct drbd_peer_device *peer_device;
	struct drbd_bitmap *bm;
	sector_t esector, nr_sectors;
	unsigned long irq_flags;
	unsigned long modified = 0;
	int cbt_index;

	if (size <= 0 || !IS_ALIGNED(size, 512)) {
		drbd_err(device, "%s sector: %llus, size: %d\n",
			 __func__, (unsigned long long)sector, size);
		return 0;
	}

	if (!get_ldev(device))
		return 0; /* no disk, no metadata, no bitmap to set bits in */

	bm = device->bitmap;
	if (!bm) /* attached without a bitmap: nothing to track */
		goto out;
	mask &= (1 << bm->bm_max_peers) - 1;

	cbt_index = drbd_cbt_bitmap_index(device->ldev);
	if (cbt_index != -1)
		mask &= ~(1UL << cbt_index);  /* not clearing anything out of CBT */

	nr_sectors = get_capacity(device->vdisk);
	esector = sector + (size >> 9) - 1;

	if (!expect(device, sector < nr_sectors))
		goto out;
	if (!expect(device, esector < nr_sectors))
		esector = nr_sectors - 1;

	/* For marking sectors as out of sync, we need to round up. */
	set_start = bm_sect_to_bit(bm, sector);
	set_end = bm_sect_to_bit(bm, esector);

	/* For marking sectors as in sync, we need to round down except when we
	 * reach the end of the device: The last bit in the bitmap does not
	 * account for sectors past the end of the device.
	 * CLEAR_END can become negative here. */
	clear_start = bm_sect_to_bit(bm, sector + bm_sect_per_bit(bm) - 1);
	if (esector == nr_sectors - 1)
		clear_end = bm_sect_to_bit(bm, esector);
	else
		clear_end = bm_sect_to_bit(bm, esector + 1) - 1;

	spin_lock_irqsave(&bm->bm_all_slots_lock, irq_flags);
	rcu_read_lock();
	for_each_peer_device_rcu(peer_device, device) {
		int bitmap_index = peer_device->bitmap_index;

		if (bitmap_index == -1)
			continue;

		if (!test_and_clear_bit(bitmap_index, &mask))
			continue;

		if (test_bit(bitmap_index, &bits)) {
			if (update_sync_bits(peer_device, set_start, set_end, SET_OUT_OF_SYNC)) {
				__set_bit(bitmap_index, &modified);
				if (authoritative)
					bitmap_slot_authoritative(device, peer_device->node_id);
				else
					bitmap_slot_placeholder(device, peer_device->node_id,
								src_node_id);
			}
		} else if (clear_start <= clear_end) {
			if (update_sync_bits(peer_device, clear_start, clear_end, SET_IN_SYNC))
				__set_bit(bitmap_index, &modified);
		}
	}
	rcu_read_unlock();
	if (mask) {
		int bitmap_index;

		for_each_set_bit(bitmap_index, &mask, BITS_PER_LONG) {
			if (test_bit(bitmap_index, &bits)) {
				if (drbd_bm_set_bits(device, bitmap_index, set_start, set_end)) {
					int node_id = node_id_by_bitmap_index(device, bitmap_index);

					__set_bit(bitmap_index, &modified);
					if (node_id != -1 && authoritative)
						bitmap_slot_authoritative(device, node_id);
					else if (node_id != -1)
						bitmap_slot_placeholder(device, node_id,
									src_node_id);
				}
			} else if (clear_start <= clear_end) {
				if (drbd_bm_clear_bits(device, bitmap_index,
							clear_start, clear_end))
					__set_bit(bitmap_index, &modified);
			}
		}
	}
	spin_unlock_irqrestore(&bm->bm_all_slots_lock, irq_flags);
out:
	put_ldev(device);

	return modified;
}

unsigned long drbd_set_sync(struct drbd_device *device, sector_t sector, int size,
			    unsigned long bits, unsigned long mask)
{
	return __drbd_set_sync(device, sector, size, bits, mask, true, -1);
}

/* Record a write to the backing device in the changed block tracking slot.
 * Called before the write is submitted, with an ldev reference held.
 */
void drbd_cbt_mark(struct drbd_device *device, sector_t sector, sector_t nr_sectors)
{
	struct drbd_bitmap *bm = device->bitmap;
	int cbt_index = drbd_cbt_bitmap_index(device->ldev);

	if (cbt_index != -1 && bm && nr_sectors)
		drbd_bm_set_bits(device, cbt_index, bm_sect_to_bit(bm, sector),
				 bm_sect_to_bit(bm, sector + nr_sectors - 1));
}

/* A resync rewrites the blocks set in the peer's slot, outside the activity
 * log. Merge them into the tracking slot and write it out before the first
 * resync write, so that a crash during the resync cannot lose them: the bits a
 * crash leaves in the peer's slot get merged again when the resync restarts.
 */
void drbd_cbt_merge_resync_bits(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	int cbt_index;

	if (!get_ldev(device))
		return;

	cbt_index = drbd_cbt_bitmap_index(device->ldev);
	if (cbt_index != -1 && device->bitmap) {
		if (peer_device->bitmap_index != -1)
			drbd_bm_or_slot(device, peer_device->bitmap_index, cbt_index);
		else
			_drbd_bm_set_many_bits(device, cbt_index, 0, -1UL);
		drbd_bm_write_copy_pages(device, NULL);
	}
	put_ldev(device);
}

/* Writes resume: the bitmap on disk stops being complete. Persist that before
 * the first of them, so that no later snapshot claims otherwise. resume-io
 * calls this before it lifts the suspension, the only transition that does.
 */
void drbd_cbt_clear_flushed(struct drbd_device *device)
{
	clear_bit(CBT_BITMAPS_FLUSHED, &device->flags);

	if (!get_ldev(device))
		return;
	if (device->ldev->md.cbt.flags & CBT_BOOKMARK_FLUSHED) {
		WRITE_ONCE(device->ldev->md.cbt.flags,
			   device->ldev->md.cbt.flags & ~CBT_BOOKMARK_FLUSHED);
		drbd_md_mark_dirty(device);
		drbd_md_sync_if_dirty(device);
	}
	put_ldev(device);
}

/* A sync target sets every other peer out of sync for each block it receives,
 * without knowing which of them lack it: these bits are not authoritative.
 * src_node_id names the node whose resync data this is, so the slots know who
 * can retire the placeholders; -1 where no node can (a local read error).
 */
unsigned long drbd_set_all_out_of_sync(struct drbd_device *device, int src_node_id,
				       sector_t sector, int size)
{
	return __drbd_set_sync(device, sector, size, -1, -1, false, src_node_id);
}

/* Do the bits standing toward this peer decide a reconcile at equal current
 * UUIDs? They do when the setter had a reason to believe the peer lacks the
 * blocks, and they do when they are placeholders that nothing can retire any
 * more: their retirement is a P_PEERS_IN_SYNC from the node whose resync set
 * them, and that node is unreachable.
 *
 * Bits that are neither decide nothing.  A sync target marks its *other*
 * peers, so a slot toward the only peer that has one never holds placeholders
 * at all -- unless the record names a peer that was forgotten since, which is
 * the source gone for good that this is about.  Beyond that, while this node
 * runs it knows which bits are which:
 * drbd_md_slot_emptied() drops the record with the last bit, so a slot that
 * filled up since then is described by its source set alone, and an empty one
 * says an invalidate or a full sync set these bits.
 *
 * That record is not in the meta data, and a newly allocated slot inherits
 * the day-0 tracking bits without one, so for those bits the slot asks the
 * weaker question -- is there any other peer left that could still sort this
 * out -- rather than dropping the record, which is the direction that costs
 * the data.
 */
bool drbd_bitmap_slot_decides(struct drbd_peer_device *peer_device)
{
	struct drbd_device *device = peer_device->device;
	struct drbd_peer_device *peer_device_i;
	struct drbd_peer_md *peer_md;
	bool complete, retirable = false;
	int node_id, other_slots = 0;
	u64 may_retire;

	if (!get_ldev(device))
		return false;

	peer_md = &device->ldev->md.peers[peer_device->node_id];
	if (test_bit(__MDF_PEER_BITMAP_AUTHORITATIVE, &peer_md->flags)) {
		put_ldev(device);
		return true;
	}

	if (!drbd_bm_total_weight(peer_device)) {
		put_ldev(device);
		return false;
	}

	may_retire = peer_md->placeholder_src;
	complete = peer_md->placeholder_src_complete;
	for (node_id = 0; node_id < DRBD_NODE_ID_MAX; node_id++) {
		if (node_id == peer_device->node_id)
			continue;
		if (test_bit(__MDF_HAVE_BITMAP, &device->ldev->md.peers[node_id].flags))
			other_slots++;
	}
	put_ldev(device);

	if (!other_slots && !may_retire)
		return false;
	if (complete && !may_retire)
		return false;
	/* bits of unrecorded origin: any peer may be the one to retire them */
	if (!complete)
		may_retire = 0;

	rcu_read_lock();
	for_each_peer_device_rcu(peer_device_i, device) {
		if (peer_device_i == peer_device)
			continue;
		if (may_retire && !(may_retire & NODE_MASK(peer_device_i->node_id)))
			continue;
		if (peer_device_i->connection->cstate[NOW] == C_CONNECTED)
			retirable = true;
	}
	rcu_read_unlock();

	return !retirable;
}
