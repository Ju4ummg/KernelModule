// cryptochannel.c
// Compilar como módulo do kernel
#include <linux/module.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/wait.h>
#include <linux/list.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/errno.h>

#define DEVICE_NAME "cryptochannel"
#define PROC_DIRNAME "cryptochannel"
#define CONFIG_BUFSIZE 512
#define DEFAULT_MAX_MSGS 16
#define MAX_KEY_LEN 256
#define MAX_MSG_SIZE 4096

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Equipe");
MODULE_DESCRIPTION("cryptochannel: dispositivo de caractere com criptografia e /proc");
MODULE_VERSION("1.0");

/* --- Estruturas internas --- */
struct msg_node {
    struct list_head list;
    size_t len;
    char *data; // encrypted data
};

static LIST_HEAD(msg_list);
static struct mutex list_lock;
static wait_queue_head_t read_queue;

/* configuration & stats */
static char cipher_key[MAX_KEY_LEN] = "secret";
static size_t cipher_key_len = 6;
static unsigned int max_msgs = DEFAULT_MAX_MSGS;
static char cipher_algo[16] = "xor";

/* stats */
static u64 stat_messages = 0;
static u64 stat_bytes_encrypted = 0;
static u64 stat_bytes_decrypted = 0;
static u64 stat_errors = 0;

/* helper to get current queue length (caller holds lock) */
static unsigned int queue_length_locked(void)
{
    struct msg_node *n;
    unsigned int count = 0;
    list_for_each_entry(n, &msg_list, list)
        count++;
    return count;
}

/* --- Crypto: XOR cipher (key repeating) --- */
static void xor_crypt(char *dst, const char *src, size_t len)
{
    size_t i;
    size_t k = cipher_key_len ? cipher_key_len : 1;
    for (i = 0; i < len; i++)
        dst[i] = src[i] ^ cipher_key[i % k];
}

/* High-level encrypt/decrypt dispatch (only xor implemented) */
static void encrypt_buf(char *dst, const char *src, size_t len)
{
    if (strcmp(cipher_algo, "xor") == 0)
        xor_crypt(dst, src, len);
    else
        xor_crypt(dst, src, len); // fallback
}
static void decrypt_buf(char *dst, const char *src, size_t len)
{
    /* XOR is symmetric */
    encrypt_buf(dst, src, len);
}

/* --- Character device ops --- */
static ssize_t crypt_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos)
{
    char *kbuf = NULL;
    char *enc = NULL;
    struct msg_node *node = NULL;
    ssize_t ret = 0;
    if (count == 0) return 0;
    if (count > MAX_MSG_SIZE) {
        stat_errors++;
        return -EINVAL;
    }

    kbuf = kmalloc(count, GFP_KERNEL);
    if (!kbuf) { stat_errors++; return -ENOMEM; }
    if (copy_from_user(kbuf, ubuf, count)) { kfree(kbuf); stat_errors++; return -EFAULT; }

    enc = kmalloc(count, GFP_KERNEL);
    if (!enc) { kfree(kbuf); stat_errors++; return -ENOMEM; }
    /* encrypt */
    encrypt_buf(enc, kbuf, count);

    node = kmalloc(sizeof(*node), GFP_KERNEL);
    if (!node) { kfree(kbuf); kfree(enc); stat_errors++; return -ENOMEM; }
    node->data = enc;
    node->len = count;
    INIT_LIST_HEAD(&node->list);

    mutex_lock(&list_lock);
    if (queue_length_locked() >= max_msgs) {
        /* queue full */
        mutex_unlock(&list_lock);
        kfree(kbuf);
        kfree(enc);
        kfree(node);
        stat_errors++;
        return -ENOSPC;
    }
    list_add_tail(&node->list, &msg_list);
    stat_messages++;
    stat_bytes_encrypted += count;
    mutex_unlock(&list_lock);

    kfree(kbuf);
    wake_up_interruptible(&read_queue);
    ret = count;
    return ret;
}

static ssize_t crypt_read(struct file *file, char __user *ubuf, size_t count, loff_t *ppos)
{
    struct msg_node *node = NULL;
    char *dec = NULL;
    ssize_t ret = 0;

    /* block until a message available */
    wait_event_interruptible(read_queue, !list_empty(&msg_list) || !module_refcount(NULL)); // simple wake condition

    mutex_lock(&list_lock);
    if (list_empty(&msg_list)) {
        mutex_unlock(&list_lock);
        return 0;
    }
    node = list_first_entry(&msg_list, struct msg_node, list);
    list_del(&node->list);
    mutex_unlock(&list_lock);

    if (count < node->len) {
        /* user buffer too small: put node back and return error */
        mutex_lock(&list_lock);
        list_add(&node->list, &msg_list);
        mutex_unlock(&list_lock);
        stat_errors++;
        return -EINVAL;
    }

    dec = kmalloc(node->len, GFP_KERNEL);
    if (!dec) { stat_errors++; ret = -ENOMEM; goto out_free_node; }

    decrypt_buf(dec, node->data, node->len);

    if (copy_to_user(ubuf, dec, node->len)) { stat_errors++; ret = -EFAULT; goto out_free_dec; }

    stat_bytes_decrypted += node->len;
    ret = node->len;

out_free_dec:
    kfree(dec);
out_free_node:
    kfree(node->data);
    kfree(node);
    return ret;
}

static const struct file_operations crypt_fops = {
    .owner = THIS_MODULE,
    .write = crypt_write,
    .read = crypt_read,
    .llseek = no_llseek,
};

/* --- misc device --- */
static struct miscdevice crypt_misc = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = DEVICE_NAME,
    .fops = &crypt_fops,
};

/* --- /proc interface --- */
/* stats: read-only via seq_file */
static int stats_show(struct seq_file *m, void *v)
{
    unsigned int qlen;
    mutex_lock(&list_lock);
    qlen = queue_length_locked();
    mutex_unlock(&list_lock);

    seq_printf(m,
               "cryptochannel stats:\n"
               "messages_exchanged: %llu\n"
               "bytes_encrypted: %llu\n"
               "bytes_decrypted: %llu\n"
               "errors: %llu\n"
               "queue_length: %u\n",
               (unsigned long long)stat_messages,
               (unsigned long long)stat_bytes_encrypted,
               (unsigned long long)stat_bytes_decrypted,
               (unsigned long long)stat_errors,
               qlen);
    return 0;
}
static int stats_open(struct inode *inode, struct file *file)
{
    return single_open(file, stats_show, NULL);
}
static const struct file_operations stats_fops = {
    .owner = THIS_MODULE,
    .open = stats_open,
    .read = seq_read,
    .llseek = seq_lseek,
    .release = single_release,
};

/* config: read/write: format simple (algo=<str>\nkey=<str>\nmax_msgs=<num>\n) */
static int config_show(struct seq_file *m, void *v)
{
    seq_printf(m, "algo=%s\nkey=%s\nmax_msgs=%u\n", cipher_algo, cipher_key, max_msgs);
    return 0;
}
static int config_open(struct inode *inode, struct file *file)
{
    return single_open(file, config_show, NULL);
}
static ssize_t config_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos)
{
    char *kbuf = NULL;
    char *line, *saveptr;
    char *p;
    if (count == 0) return 0;
    if (count > CONFIG_BUFSIZE-1) return -EINVAL;
    kbuf = kmalloc(CONFIG_BUFSIZE, GFP_KERNEL);
    if (!kbuf) return -ENOMEM;
    if (copy_from_user(kbuf, ubuf, count)) { kfree(kbuf); return -EFAULT; }
    kbuf[count] = '\0';

    /* parse lines */
    line = kbuf;
    for (p = strsep(&line, "\n"); p; p = strsep(&line, "\n")) {
        if (strncmp(p, "algo=", 5) == 0) {
            char tmp[16];
            strncpy(tmp, p+5, sizeof(tmp)-1);
            tmp[sizeof(tmp)-1] = '\0';
            mutex_lock(&list_lock);
            strncpy(cipher_algo, tmp, sizeof(cipher_algo)-1);
            cipher_algo[sizeof(cipher_algo)-1] = '\0';
            mutex_unlock(&list_lock);
        } else if (strncmp(p, "key=", 4) == 0) {
            const char *k = p+4;
            size_t len = strnlen(k, MAX_KEY_LEN-1);
            mutex_lock(&list_lock);
            memset(cipher_key, 0, sizeof(cipher_key));
            strncpy(cipher_key, k, MAX_KEY_LEN-1);
            cipher_key_len = len;
            mutex_unlock(&list_lock);
        } else if (strncmp(p, "max_msgs=", 9) == 0) {
            unsigned long v = simple_strtoul(p+9, NULL, 10);
            if (v == 0) v = DEFAULT_MAX_MSGS;
            mutex_lock(&list_lock);
            max_msgs = (unsigned int)v;
            mutex_unlock(&list_lock);
        }
    }

    kfree(kbuf);
    return count;
}
static const struct file_operations config_fops = {
    .owner = THIS_MODULE,
    .open = config_open,
    .read = seq_read,
    .write = config_write,
    .llseek = seq_lseek,
    .release = single_release,
};

static struct proc_dir_entry *proc_dir;

/* --- Module init/exit --- */
static int __init crypt_init(void)
{
    int ret;

    mutex_init(&list_lock);
    init_waitqueue_head(&read_queue);

    ret = misc_register(&crypt_misc);
    if (ret) {
        pr_err("cryptochannel: misc_register failed %d\n", ret);
        return ret;
    }
    proc_dir = proc_mkdir(PROC_DIRNAME, NULL);
    if (!proc_dir) {
        pr_warn("cryptochannel: failed to create /proc/%s\n", PROC_DIRNAME);
        misc_deregister(&crypt_misc);
        return -ENOMEM;
    }
    proc_create("stats", 0444, proc_dir, &stats_fops);
    proc_create("config", 0644, proc_dir, &config_fops);

    pr_info("cryptochannel: loaded, device /dev/%s\n", DEVICE_NAME);
    return 0;
}

static void cleanup_list(void)`
{
    struct msg_node *n, *tmp;
    mutex_lock(&list_lock);
    list_for_each_entry_safe(n, tmp, &msg_list, list) {
        list_del(&n->list);
        kfree(n->data);
        kfree(n);
    }
    mutex_unlock(&list_lock);
}

static void __exit crypt_exit(void)
{
    /* wake readers */
    wake_up_interruptible_all(&read_queue);

    remove_proc_entry("stats", proc_dir);
    remove_proc_entry("config", proc_dir);
    remove_proc_entry(PROC_DIRNAME, NULL);

    cleanup_list();
    misc_deregister(&crypt_misc);
    pr_info("cryptochannel: unloaded\n");
}

module_init(crypt_init);
module_exit(crypt_exit);


MODULE LICENSE("GPL");
MODULE DESCRIPTION("EITA BIXO");
MODULE AUTHOR("SSG");