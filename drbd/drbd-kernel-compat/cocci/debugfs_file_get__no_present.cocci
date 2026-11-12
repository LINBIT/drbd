@@
identifier file, show, data, kref, ret;
@@
static int drbd_single_open(struct file *file, ...)
{
+	struct dentry *parent;
	int ret;

+	/* Without debugfs_file_get() (before linux 4.15) the debugfs core does
+	 * not keep a removed file from being opened. Serialize with d_delete()
+	 * and check that the file is still linked. */
+	parent = file->f_path.dentry->d_parent;
+	if (!parent || !parent->d_inode)
+		return -ESTALE;
+	inode_lock(d_inode(parent));
+	if (!simple_positive(file->f_path.dentry) || !kref_get_unless_zero(kref)) {
+		inode_unlock(d_inode(parent));
+		return -ESTALE;
+	}
+	inode_unlock(d_inode(parent));
-	if (!kref_get_unless_zero(kref))
-		return -ESTALE;

	ret = single_open(file, show, data);
	...
}

@@
identifier file, peer_device, connection, device, got_connection, got_device;
@@
static int drbd_single_open_peer_device(struct file *file, ...)
{
+	struct dentry *parent;
	struct drbd_device *device = peer_device->device;
	...
+	parent = file->f_path.dentry->d_parent;
+	if (!parent || !parent->d_inode)
+		return -ESTALE;
+	inode_lock(d_inode(parent));
+	if (!simple_positive(file->f_path.dentry)) {
+		inode_unlock(d_inode(parent));
+		return -ESTALE;
+	}

	got_connection = kref_get_unless_zero(&connection->kref);
	got_device = kref_get_unless_zero(&device->kref);
+	inode_unlock(d_inode(parent));
	...
}
