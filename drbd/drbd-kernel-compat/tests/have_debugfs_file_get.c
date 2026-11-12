/* { "version": "v4.15-rc1", "commit": "e9117a5a4bf65d8e99f060d356a04d27a60b436d", "comment": "debugfs core blocks removal during ->open() and refuses removed files", "author": "Nicolai Stange <nicstange@gmail.com>", "date": "Tue Oct 31 00:15:48 2017 +0100" } */

#include <linux/debugfs.h>

int foo(struct dentry *dentry);
int foo(struct dentry *dentry)
{
	return debugfs_file_get(dentry);
}
