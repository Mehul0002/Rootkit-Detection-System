/*
 * Linux Kernel Module for Rootkit Detection
 * This code is designed to run on Linux systems with kernel headers.
 * The C/C++ errors shown in VSCode are expected on non-Linux systems.
 * Compile on Ubuntu/Debian Linux with: make && sudo insmod rootkit_scan.ko
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <linux/kallsyms.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Rootkit Detector");
MODULE_DESCRIPTION("Kernel module for rootkit detection");
MODULE_VERSION("1.0");

// Syscall table pointer
static unsigned long *syscall_table;

// Original syscalls (for comparison)
static asmlinkage long (*original_openat)(const struct pt_regs *regs);
static asmlinkage long (*original_read)(const struct pt_regs *regs);

// Proc entry
static struct proc_dir_entry *proc_entry;

// Detection results
static char *detection_results = NULL;

// Function to check if process is hidden (not in /proc)
static int is_process_hidden(pid_t pid) {
    struct file *filp;
    char path[256];
    int hidden = 1;

    snprintf(path, sizeof(path), "/proc/%d", pid);
    filp = filp_open(path, O_RDONLY, 0);
    if (!IS_ERR(filp)) {
        hidden = 0;
        filp_close(filp, NULL);
    }
    return hidden;
}

// Function to detect hidden processes
static void detect_hidden_processes(struct seq_file *m) {
    struct task_struct *task;
    int hidden_count = 0;

    seq_printf(m, "Hidden Processes:\n");
    for_each_process(task) {
        if (is_process_hidden(task->pid)) {
            seq_printf(m, "PID: %d, Name: %s\n", task->pid, task->comm);
            hidden_count++;
        }
    }
    if (hidden_count == 0) {
        seq_printf(m, "None detected\n");
    }
    seq_printf(m, "\n");
}

// Function to check syscall table for hooks
static void detect_syscall_hooks(struct seq_file *m) {
    unsigned long addr;

    seq_printf(m, "Syscall Table Hooks:\n");

    // Check openat syscall
    addr = syscall_table[__NR_openat];
    if (addr != (unsigned long)ksys_openat) {
        seq_printf(m, "openat syscall hooked at 0x%lx\n", addr);
    }

    // Check read syscall
    addr = syscall_table[__NR_read];
    if (addr != (unsigned long)ksys_read) {
        seq_printf(m, "read syscall hooked at 0x%lx\n", addr);
    }

    seq_printf(m, "Syscall table check complete\n\n");
}

// Function to detect hidden kernel modules
static void detect_hidden_modules(struct seq_file *m) {
    struct module *mod;
    struct file *filp;
    char line[256];
    int hidden_count = 0;

    seq_printf(m, "Hidden Kernel Modules:\n");

    // Read /proc/modules and compare with loaded modules
    filp = filp_open("/proc/modules", O_RDONLY, 0);
    if (!IS_ERR(filp)) {
        // This is a simplified check; in practice, parse /proc/modules
        seq_printf(m, "Module list comparison not fully implemented\n");
        filp_close(filp, NULL);
    }

    // Check for known rootkit modules (simplified)
    list_for_each_entry(mod, &THIS_MODULE->list, list) {
        if (strcmp(mod->name, "rootkit_example") == 0) {
            seq_printf(m, "Suspicious module: %s\n", mod->name);
            hidden_count++;
        }
    }

    if (hidden_count == 0) {
        seq_printf(m, "None detected\n");
    }
    seq_printf(m, "\n");
}

// Seq file operations
static int rootkit_scan_show(struct seq_file *m, void *v) {
    seq_printf(m, "Rootkit Detection Scan Results\n");
    seq_printf(m, "================================\n\n");

    detect_hidden_processes(m);
    detect_syscall_hooks(m);
    detect_hidden_modules(m);

    seq_printf(m, "Scan completed.\n");
    return 0;
}

static int rootkit_scan_open(struct inode *inode, struct file *file) {
    return single_open(file, rootkit_scan_show, NULL);
}

static const struct proc_ops rootkit_scan_ops = {
    .proc_open = rootkit_scan_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

// Module init
static int __init rootkit_scan_init(void) {
    // Get syscall table address
    syscall_table = (unsigned long *)kallsyms_lookup_name("sys_call_table");
    if (!syscall_table) {
        pr_err("Cannot find syscall table\n");
        return -EINVAL;
    }

    // Create /proc entry
    proc_entry = proc_create("rootkit_scan", 0444, NULL, &rootkit_scan_ops);
    if (!proc_entry) {
        pr_err("Failed to create /proc/rootkit_scan\n");
        return -ENOMEM;
    }

    pr_info("Rootkit detection module loaded\n");
    return 0;
}

// Module exit
static void __exit rootkit_scan_exit(void) {
    if (proc_entry) {
        proc_remove(proc_entry);
    }
    if (detection_results) {
        kfree(detection_results);
    }
    pr_info("Rootkit detection module unloaded\n");
}

module_init(rootkit_scan_init);
module_exit(rootkit_scan_exit);
