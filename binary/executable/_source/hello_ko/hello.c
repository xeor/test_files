#include <linux/init.h>
#include <linux/module.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Test Files");
MODULE_DESCRIPTION("test_files hello world module");
MODULE_VERSION("1.0.0");

static int __init hello_init(void)
{
	pr_info("Hello world\n");
	return 0;
}

static void __exit hello_exit(void)
{
}

module_init(hello_init);
module_exit(hello_exit);
