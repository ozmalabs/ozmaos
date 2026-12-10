#include <linux/init.h>
#include <linux/module.h>

static int __init ozmaos_probe_init(void)
{
	pr_info("ozmaos_probe: loaded\n");
	return 0;
}

static void __exit ozmaos_probe_exit(void)
{
	pr_info("ozmaos_probe: unloaded\n");
}

module_init(ozmaos_probe_init);
module_exit(ozmaos_probe_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Harmless OzmaOS provisional kernel module load probe");
