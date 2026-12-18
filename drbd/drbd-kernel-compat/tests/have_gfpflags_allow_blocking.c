/* { "version": "v4.4-rc1", "commit": "d0164adc89f6bb374d304ffcc375c6d2652fe67d", "comment": "gfpflags_allow_blocking() tells whether a gfp_mask may sleep", "author": "Mel Gorman <mgorman@techsingularity.net>", "date": "Fri Nov 6 16:28:21 2015 -0800" } */

#include <linux/gfp.h>

bool foo(gfp_t gfp_mask)
{
	return gfpflags_allow_blocking(gfp_mask);
}
