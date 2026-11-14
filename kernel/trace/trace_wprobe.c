// SPDX-License-Identifier: GPL-2.0
/*
 * Hardware-breakpoint-based tracing events
 *
 * Copyright (C) 2023, Masami Hiramatsu <mhiramat@kernel.org>
 */
#define pr_fmt(fmt)	"trace_wprobe: " fmt

#include <linux/atomic.h>
#include <linux/compiler.h>
#include <linux/cpu.h>
#include <linux/cpuhotplug.h>
#include <linux/errno.h>
#include <linux/hw_breakpoint.h>
#include <linux/kallsyms.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/preempt.h>
#include <linux/rculist.h>
#include <linux/security.h>
#include <linux/spinlock.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <linux/irq_work.h>

#include <asm/ptrace.h>

#include "trace.h"
#include "trace_btf.h"
#include "trace_dynevent.h"
#include "trace_probe.h"
#include "trace_probe_kernel.h"
#include "trace_probe_tmpl.h"
#include "trace_output.h"

#define WPROBE_EVENT_SYSTEM "wprobes"

static int trace_wprobe_create(const char *raw_command);
static int trace_wprobe_show(struct seq_file *m, struct dyn_event *ev);
static int trace_wprobe_release(struct dyn_event *ev);
static bool trace_wprobe_is_busy(struct dyn_event *ev);
static bool trace_wprobe_match(const char *system, const char *event,
			       int argc, const char **argv, struct dyn_event *ev);

static struct dyn_event_operations trace_wprobe_ops = {
	.create = trace_wprobe_create,
	.show = trace_wprobe_show,
	.is_busy = trace_wprobe_is_busy,
	.free = trace_wprobe_release,
	.match = trace_wprobe_match,
};

struct trace_wprobe {
	struct dyn_event	devent;
	struct list_head	active_list;
	struct perf_event * __percpu *bp_event;
	unsigned long		addr;
#ifdef CONFIG_WPROBE_TRIGGERS
	unsigned long		orig_addr;
	int			trigger_ref;
	struct trace_event_file	*trigger_file;
#endif
	int			offset;
	int			len;
	int			type;
	const char		*symbol;
	raw_spinlock_t		lock;
	struct irq_work		irq_work;
	struct work_struct	work;
	atomic_t		missed;
	/*
	 * work_pending is set to 1 before irq_work_queue() and cleared to 0
	 * after wprobe_work_func() finishes on_each_cpu(). This prevents a
	 * new trigger from overwriting tw->addr while the work is propagating
	 * the old address to per-CPU debug registers via IPI.
	 */
	atomic_t		work_pending;
	struct trace_probe	tp;
};

static bool is_trace_wprobe(struct dyn_event *ev)
{
	return ev->ops == &trace_wprobe_ops;
}

static struct trace_wprobe *to_trace_wprobe(struct dyn_event *ev)
{
	return container_of(ev, struct trace_wprobe, devent);
}

static DEFINE_MUTEX(wprobe_mutex);
static LIST_HEAD(active_wprobes);

#define for_each_trace_wprobe(pos, dpos)			\
	for_each_dyn_event(dpos)				\
		if (is_trace_wprobe(dpos) && (pos = to_trace_wprobe(dpos)))

static bool trace_wprobe_is_busy(struct dyn_event *ev)
{
	struct trace_wprobe *tw = to_trace_wprobe(ev);

	return trace_probe_is_enabled(&tw->tp);
}

static int __parse_address_spec(const char *spec, unsigned long *addr, int *type,
				int *len, char **symbol, int *offset, bool is_match);

static inline unsigned long trace_wprobe_orig_addr(struct trace_wprobe *tw)
{
#ifdef CONFIG_WPROBE_TRIGGERS
	return tw->orig_addr;
#else
	return tw->addr;
#endif
}

static bool trace_wprobe_match_command_head(struct trace_wprobe *tw,
					    int argc, const char **argv)
{
	char *symbol __free(kfree) = NULL;
	unsigned long addr;
	int type, len, offset;

	if (!argc)
		return true;

	if (__parse_address_spec(argv[0], &addr, &type, &len, &symbol, &offset, true))
		return false;

	if (tw->type != type || tw->len != len)
		return false;

	if (tw->symbol) {
		if (!symbol || strcmp(tw->symbol, symbol) != 0 ||
		    tw->offset != offset)
			return false;
	} else if (symbol || trace_wprobe_orig_addr(tw) != addr) {
		return false;
	}

	argc--;
	argv++;
	return trace_probe_match_command_args(&tw->tp, argc, argv);
}

static bool trace_wprobe_match(const char *system, const char *event,
			       int argc, const char **argv, struct dyn_event *ev)
{
	struct trace_wprobe *tw = to_trace_wprobe(ev);

	if (event[0] != '\0' && strcmp(trace_probe_name(&tw->tp), event))
		return false;

	if (system && strcmp(trace_probe_group_name(&tw->tp), system))
		return false;

	return trace_wprobe_match_command_head(tw, argc, argv);
}

/*
 * Note that we don't verify the fetch_insn code, since it does not come
 * from user space.
 */
static int
process_fetch_insn(struct fetch_insn *code, void *rec, void *edata,
		   void *dest, void *base)
{
	void *baddr = rec;
	unsigned long val;
	int ret;

retry:
	/* 1st stage: get value from context */
	switch (code->op) {
	case FETCH_OP_BADDR:
		val = (unsigned long)baddr;
		break;
	case FETCH_NOP_SYMBOL:	/* Ignore a place holder */
		code++;
		goto retry;
	default:
		ret = process_common_fetch_insn(code, &val);
		if (ret < 0)
			return ret;
	}
	code++;

	return process_fetch_insn_bottom(code, val, dest, base);
}
NOKPROBE_SYMBOL(process_fetch_insn)

static void wprobe_trace_handler(struct trace_wprobe *tw,
				 unsigned long addr,
				 struct pt_regs *regs,
				 struct trace_event_file *trace_file)
{
	struct wprobe_trace_entry_head *entry;
	struct trace_event_call *call = trace_probe_event_call(&tw->tp);
	struct trace_event_buffer fbuffer;
	int dsize;

	if (WARN_ON_ONCE(call != trace_file->event_call))
		return;

	if (trace_trigger_soft_disabled(trace_file))
		return;

	dsize = __get_data_size(&tw->tp, (void *)addr, NULL);

	entry = trace_event_buffer_reserve(&fbuffer, trace_file,
					   sizeof(*entry) + tw->tp.size + dsize);
	if (!entry)
		return;

	entry->ip = instruction_pointer(regs);
	store_trace_args(&entry[1], &tw->tp, (void *)addr, NULL, sizeof(*entry), dsize);

	fbuffer.regs = regs;
	trace_event_buffer_commit(&fbuffer);
}

static void wprobe_perf_handler(struct perf_event *bp,
			      struct perf_sample_data *data,
			      struct pt_regs *regs)
{
	struct trace_wprobe *tw = bp->overflow_handler_context;
	struct event_file_link *link;
	unsigned long addr = READ_ONCE(bp->attr.bp_addr);

	if (READ_ONCE(tw->addr) != addr)
		return;

	/*
	 * Hardware breakpoint (#DB) runs with IRQs disabled without
	 * incrementing preempt_count. Disable preemption here so that
	 * tracing_gen_ctx_dec() in trace_event_buffer_reserve() and
	 * event triggers does not underflow trace_ctx.
	 */
	guard(preempt_notrace)();

	trace_probe_for_each_link_rcu(link, &tw->tp)
		wprobe_trace_handler(tw, addr, regs, link->file);
}

static int __register_trace_wprobe(struct trace_wprobe *tw)
{
	struct perf_event_attr attr;
	int i, ret;

	if (tw->bp_event)
		return -EINVAL;

	for (i = 0; i < tw->tp.nr_args; i++) {
		ret = traceprobe_update_arg(&tw->tp.args[i]);
		if (ret)
			return ret;
	}

	hw_breakpoint_init(&attr);
	attr.bp_addr = tw->addr;
	attr.bp_len = tw->len;
	attr.bp_type = tw->type;

	cpus_read_lock();
	tw->bp_event = register_wide_hw_breakpoint_cpuslocked(&attr,
							      wprobe_perf_handler,
							      tw);
	if (IS_ERR_PCPU(tw->bp_event)) {
		int ret = PTR_ERR_PCPU(tw->bp_event);

		tw->bp_event = NULL;
		cpus_read_unlock();
		return ret;
	}

	mutex_lock(&wprobe_mutex);
	list_add(&tw->active_list, &active_wprobes);
	mutex_unlock(&wprobe_mutex);
	cpus_read_unlock();

	return 0;
}

static void __unregister_trace_wprobe(struct trace_wprobe *tw)
{
	struct perf_event * __percpu *bp_event;
	unsigned long flags;

	if (tw->bp_event) {
		mutex_lock(&wprobe_mutex);
		list_del_init(&tw->active_list);
		mutex_unlock(&wprobe_mutex);

		raw_spin_lock_irqsave(&tw->lock, flags);
		bp_event = tw->bp_event;
		WRITE_ONCE(tw->bp_event, NULL);
		raw_spin_unlock_irqrestore(&tw->lock, flags);

		irq_work_sync(&tw->irq_work);
		cancel_work_sync(&tw->work);
		atomic_set(&tw->work_pending, 0);
		unregister_wide_hw_breakpoint(bp_event);
#ifdef CONFIG_WPROBE_TRIGGERS
		WRITE_ONCE(tw->addr, tw->orig_addr);
#endif
	}
}

static int wprobe_cpu_online(unsigned int cpu)
{
	struct trace_wprobe *tw;

	mutex_lock(&wprobe_mutex);
	list_for_each_entry(tw, &active_wprobes, active_list) {
		if (tw->bp_event && !per_cpu(*tw->bp_event, cpu)) {
			struct perf_event_attr attr;
			struct perf_event *bp;

			hw_breakpoint_init(&attr);
			attr.bp_addr = READ_ONCE(tw->addr);
			attr.bp_len = tw->len;
			attr.bp_type = tw->type;

			bp = perf_event_create_kernel_counter(&attr, cpu, NULL,
							      wprobe_perf_handler, tw);
			if (!IS_ERR(bp))
				per_cpu(*tw->bp_event, cpu) = bp;
		}
	}
	mutex_unlock(&wprobe_mutex);

	return 0;
}

static int wprobe_cpu_offline(unsigned int cpu)
{
	struct trace_wprobe *tw;

	mutex_lock(&wprobe_mutex);
	list_for_each_entry(tw, &active_wprobes, active_list) {
		if (tw->bp_event) {
			struct perf_event *bp = per_cpu(*tw->bp_event, cpu);

			if (bp) {
				per_cpu(*tw->bp_event, cpu) = NULL;
				unregister_hw_breakpoint(bp);
			}
		}
	}
	mutex_unlock(&wprobe_mutex);

	return 0;
}

static int trace_wprobe_update_local(struct trace_wprobe *tw, unsigned long addr)
{
	struct perf_event * __percpu *pevent;
	struct perf_event *bp;

	pevent = READ_ONCE(tw->bp_event);
	if (!pevent)
		return -EINVAL;

	bp = *this_cpu_ptr(pevent);
	if (!bp)
		return -EINVAL;

	if (bp->attr.bp_addr == addr)
		return 0;

	return modify_local_hw_breakpoint_addr(bp, addr);
}

static void wprobe_smp_update_func(void *info)
{
	struct trace_wprobe *tw = info;
	unsigned long addr = READ_ONCE(tw->addr);

	if (trace_wprobe_update_local(tw, addr))
		atomic_inc(&tw->missed);
}

static void wprobe_work_func(struct work_struct *work)
{
	struct trace_wprobe *tw = container_of(work, struct trace_wprobe, work);

	cpus_read_lock();
	on_each_cpu(wprobe_smp_update_func, tw, true);
	cpus_read_unlock();
	/*
	 * Clear work_pending after all CPUs have updated their local debug
	 * registers.  A new trigger may now update tw->addr and queue a new
	 * irq_work.
	 */
	atomic_set(&tw->work_pending, 0);
}

static void wprobe_irq_work_func(struct irq_work *irq_work)
{
	struct trace_wprobe *tw = container_of(irq_work, struct trace_wprobe, irq_work);

	schedule_work(&tw->work);
}

static void free_trace_wprobe(struct trace_wprobe *tw)
{
	if (tw) {
		if (tw->work.func) {
			irq_work_sync(&tw->irq_work);
			cancel_work_sync(&tw->work);
		}
		trace_probe_cleanup(&tw->tp);
		kfree(tw->symbol);
		kfree(tw);
	}
}
DEFINE_FREE(free_trace_wprobe, struct trace_wprobe *,
	if (!IS_ERR_OR_NULL(_T))
		free_trace_wprobe(_T))


static struct trace_wprobe *alloc_trace_wprobe(const char *group,
					       const char *event,
					       const char *symbol,
					       int offset,
					       unsigned long addr,
					       int len, int type, int nargs)
{
	struct trace_wprobe *tw __free(free_trace_wprobe) = NULL;
	int ret;

	tw = kzalloc_flex(*tw, tp.args, nargs);
	if (!tw)
		return ERR_PTR(-ENOMEM);

	raw_spin_lock_init(&tw->lock);
	INIT_LIST_HEAD(&tw->active_list);
	init_irq_work(&tw->irq_work, wprobe_irq_work_func);
	INIT_WORK(&tw->work, wprobe_work_func);
	atomic_set(&tw->missed, 0);
	atomic_set(&tw->work_pending, 0);

	if (symbol) {
		tw->symbol = kstrdup(symbol, GFP_KERNEL);
		if (!tw->symbol)
			return ERR_PTR(-ENOMEM);
	}
	tw->offset = offset;
	tw->addr = addr;
#ifdef CONFIG_WPROBE_TRIGGERS
	tw->orig_addr = addr;
#endif
	tw->len = len;
	tw->type = type;

	ret = trace_probe_init(&tw->tp, event, group, false, nargs);
	if (ret < 0)
		return ERR_PTR(ret);

	dyn_event_init(&tw->devent, &trace_wprobe_ops);
	return_ptr(tw);
}

static struct trace_wprobe *find_trace_wprobe(const char *event,
					      const char *group)
{
	struct dyn_event *pos;
	struct trace_wprobe *tw;

	for_each_trace_wprobe(tw, pos)
		if (strcmp(trace_probe_name(&tw->tp), event) == 0 &&
		    strcmp(trace_probe_group_name(&tw->tp), group) == 0)
			return tw;
	return NULL;
}

static enum print_line_t
print_wprobe_event(struct trace_iterator *iter, int flags,
		   struct trace_event *event)
{
	struct wprobe_trace_entry_head *field;
	struct trace_seq *s = &iter->seq;
	struct trace_probe *tp;

	field = (struct wprobe_trace_entry_head *)iter->ent;
	tp = trace_probe_primary_from_call(
		container_of(event, struct trace_event_call, event));
	if (WARN_ON_ONCE(!tp))
		goto out;

	trace_seq_printf(s, "%s: (", trace_probe_name(tp));

	if (!seq_print_ip_sym_offset(s, field->ip, flags))
		goto out;

	trace_seq_putc(s, ')');

	if (trace_probe_print_args(s, tp->args, tp->nr_args,
			     (u8 *)&field[1], field) < 0)
		goto out;

	trace_seq_putc(s, '\n');
out:
	return trace_handle_return(s);
}

static int wprobe_event_define_fields(struct trace_event_call *event_call)
{
	int ret;
	struct wprobe_trace_entry_head field;
	struct trace_probe *tp;

	tp = trace_probe_primary_from_call(event_call);
	if (WARN_ON_ONCE(!tp))
		return -ENOENT;

	DEFINE_FIELD(unsigned long, ip, FIELD_STRING_IP, 0);

	return traceprobe_define_arg_fields(event_call, sizeof(field), tp);
}

static struct trace_event_functions wprobe_funcs = {
	.trace	= print_wprobe_event
};

static struct trace_event_fields wprobe_fields_array[] = {
	{ .type = TRACE_FUNCTION_TYPE,
	  .define_fields = wprobe_event_define_fields },
	{}
};

static int wprobe_register(struct trace_event_call *event,
			   enum trace_reg type, void *data);

static inline void init_trace_event_call(struct trace_wprobe *tw)
{
	struct trace_event_call *call = trace_probe_event_call(&tw->tp);

	call->event.funcs = &wprobe_funcs;
	call->class->fields_array = wprobe_fields_array;
	call->flags = TRACE_EVENT_FL_WPROBE;
	call->class->reg = wprobe_register;
}

static int register_wprobe_event(struct trace_wprobe *tw)
{
	init_trace_event_call(tw);
	return trace_probe_register_event_call(&tw->tp);
}

static int register_trace_wprobe_event(struct trace_wprobe *tw)
{
	struct trace_wprobe *old_tw;
	int ret;

	guard(mutex)(&event_mutex);

	old_tw = find_trace_wprobe(trace_probe_name(&tw->tp),
				   trace_probe_group_name(&tw->tp));
	if (old_tw) {
		/*
		 * Wprobe does not support sibling probes because the event
		 * trigger (set_wprobe/clear_wprobe) identifies the target
		 * wprobe by its event name. Having multiple wprobes sharing
		 * the same event name would make the target ambiguous.
		 */
		trace_probe_log_set_index(0);
		trace_probe_log_err(0, WPROBE_NO_SIBLING);
		return -EBUSY;
	}

	ret = register_wprobe_event(tw);
	if (ret) {
		trace_probe_log_set_index(0);
		if (ret == -EEXIST)
			trace_probe_log_err(0, EVENT_EXIST);
		else if (ret != -ENOMEM)
			trace_probe_log_err(0, FAIL_REG_PROBE);
		return ret;
	}

	dyn_event_add(&tw->devent, trace_probe_event_call(&tw->tp));
	return 0;
}
static int unregister_wprobe_event(struct trace_wprobe *tw)
{
	return trace_probe_unregister_event_call(&tw->tp);
}

static int unregister_trace_wprobe(struct trace_wprobe *tw)
{
	if (trace_probe_has_sibling(&tw->tp))
		goto unreg;

	if (trace_probe_is_enabled(&tw->tp))
		return -EBUSY;

	if (trace_event_dyn_busy(trace_probe_event_call(&tw->tp)))
		return -EBUSY;

	if (unregister_wprobe_event(tw))
		return -EBUSY;

unreg:
	__unregister_trace_wprobe(tw);
	dyn_event_remove(&tw->devent);
	trace_probe_unlink(&tw->tp);

	return 0;
}

static int enable_trace_wprobe(struct trace_event_call *call,
			       struct trace_event_file *file)
{
	struct trace_probe *tp;
	struct trace_wprobe *tw;
	bool enabled;
	int ret = 0;

	tp = trace_probe_primary_from_call(call);
	if (WARN_ON_ONCE(!tp))
		return -ENODEV;

#ifdef CONFIG_WPROBE_TRIGGERS
	/*
	 * Reject enabling a trigger-managed wprobe from another trace
	 * instance while triggers own it. The first trigger calls into
	 * here before incrementing tw->trigger_ref, and subsequent
	 * triggers in the same instance only bump sm_ref without
	 * invoking TRACE_REG_REGISTER again.
	 */
	list_for_each_entry(tw, trace_probe_probe_list(tp), tp.list) {
		if (tw->trigger_ref > 0)
			return -EBUSY;
	}
#endif

	enabled = trace_probe_is_enabled(tp);

	if (file) {
		ret = trace_probe_add_file(tp, file);
		if (ret)
			return ret;
	} else {
		trace_probe_set_flag(tp, TP_FLAG_PROFILE);
	}

	if (!enabled) {
		list_for_each_entry(tw, trace_probe_probe_list(tp), tp.list) {
			ret = __register_trace_wprobe(tw);
			if (ret < 0) {
				struct trace_wprobe *tmp;

				list_for_each_entry(tmp, trace_probe_probe_list(tp), tp.list) {
					if (tmp == tw)
						break;
					__unregister_trace_wprobe(tmp);
				}
				if (file)
					trace_probe_remove_file(tp, file);
				else
					trace_probe_clear_flag(tp, TP_FLAG_PROFILE);
				return ret;
			}
		}
	}

	return 0;
}

static int disable_trace_wprobe(struct trace_event_call *call,
				struct trace_event_file *file)
{
	struct trace_wprobe *tw;
	struct trace_probe *tp;

	tp = trace_probe_primary_from_call(call);
	if (WARN_ON_ONCE(!tp))
		return -ENODEV;

	if (file) {
		if (!trace_probe_get_file_link(tp, file))
			return -ENOENT;
		if (!trace_probe_has_single_file(tp))
			goto out;
		trace_probe_clear_flag(tp, TP_FLAG_TRACE);
	} else {
		trace_probe_clear_flag(tp, TP_FLAG_PROFILE);
	}

	if (!trace_probe_is_enabled(tp)) {
		list_for_each_entry(tw, trace_probe_probe_list(tp), tp.list) {
			__unregister_trace_wprobe(tw);
		}
	}

out:
	if (file)
		trace_probe_remove_file(tp, file);

	return 0;
}

static int wprobe_register(struct trace_event_call *event,
			   enum trace_reg type, void *data)
{
	struct trace_event_file *file = data;

	switch (type) {
	case TRACE_REG_REGISTER:
		return enable_trace_wprobe(event, file);
	case TRACE_REG_UNREGISTER:
		return disable_trace_wprobe(event, file);

#ifdef CONFIG_PERF_EVENTS
	case TRACE_REG_PERF_REGISTER:
	case TRACE_REG_PERF_UNREGISTER:
	case TRACE_REG_PERF_OPEN:
	case TRACE_REG_PERF_CLOSE:
	case TRACE_REG_PERF_ADD:
	case TRACE_REG_PERF_DEL:
		return -EOPNOTSUPP;
#endif
	}
	return 0;
}

static bool trace_wprobe_is_valid_addr(unsigned long addr, int len)
{
	if (addr < TASK_SIZE_MAX)
		return false;

	if (addr & (len - 1))
		return false;

	return true;
}

#ifdef CONFIG_WPROBE_TRIGGERS
static u64 wprobe_trigger_clear_target __aligned(8);
#define WPROBE_DEFAULT_CLEAR_ADDRESS ((unsigned long)&wprobe_trigger_clear_target)
#endif

static int __parse_address_spec(const char *spec, unsigned long *addr, int *type,
				int *len, char **symbol, int *offset, bool is_match)
{
	char *_spec __free(kfree) = NULL;
	int _len = HW_BREAKPOINT_LEN_4;
	int _type = HW_BREAKPOINT_RW;
	unsigned long _addr = 0;
	int _offset = 0;
	char *at, *col;

	_spec = kstrdup(spec, GFP_KERNEL);
	if (!_spec)
		return -ENOMEM;

	at = strchr(_spec, '@');
	if (!at) {
		if (!is_match)
			trace_probe_log_err(0, BAD_ACCESS_FMT);
		return -EINVAL;
	}
	col = strchr(at + 1, ':');

	if (at != _spec) {
		*at = '\0';

		if (strcmp(_spec, "r") == 0)
			_type = HW_BREAKPOINT_R;
		else if (strcmp(_spec, "w") == 0)
			_type = HW_BREAKPOINT_W;
		else if (strcmp(_spec, "rw") == 0)
			_type = HW_BREAKPOINT_RW;
		else {
			if (!is_match)
				trace_probe_log_err(0, BAD_ACCESS_TYPE);
			return -EINVAL;
		}
	}

	if (col) {
		*col = '\0';
		if (kstrtoint(col + 1, 0, &_len)) {
			if (!is_match)
				trace_probe_log_err(col + 1 - _spec, BAD_ACCESS_LEN);
			return -EINVAL;
		}

		switch (_len) {
		case 1:
			_len = HW_BREAKPOINT_LEN_1;
			break;
		case 2:
			_len = HW_BREAKPOINT_LEN_2;
			break;
		case 4:
			_len = HW_BREAKPOINT_LEN_4;
			break;
		case 8:
			_len = HW_BREAKPOINT_LEN_8;
			break;
		default:
			if (!is_match)
				trace_probe_log_err(col + 1 - _spec, BAD_ACCESS_LEN);
			return -EINVAL;
		}
	}

#ifdef CONFIG_WPROBE_TRIGGERS
	if (strcmp(at + 1, "-1") == 0) {
		_addr = WPROBE_DEFAULT_CLEAR_ADDRESS;
	} else if (kstrtoul(at + 1, 0, &_addr) != 0) {
#else
	if (kstrtoul(at + 1, 0, &_addr) != 0) {
#endif
		char *off_str = strpbrk(at + 1, "+-");

		if (off_str) {
			if (kstrtoint(off_str, 0, &_offset) != 0) {
				if (!is_match)
					trace_probe_log_err(off_str - _spec, BAD_PROBE_ADDR);
				return -EINVAL;
			}
			*off_str = '\0';
		}
		if (at[1] == '\0') {
			if (!is_match)
				trace_probe_log_err(at + 1 - _spec, BAD_ACCESS_ADDR);
			return -EINVAL;
		}
		if (!is_match) {
			_addr = kallsyms_lookup_name(at + 1);
			if (!_addr) {
				trace_probe_log_err(at + 1 - _spec, BAD_ACCESS_ADDR);
				return -ENOENT;
			}
			_addr += _offset;
		}
		*symbol = kstrdup(at + 1, GFP_KERNEL);
		if (!*symbol)
			return -ENOMEM;
	}

	if (!is_match && !trace_wprobe_is_valid_addr(_addr, _len)) {
		trace_probe_log_err(at + 1 - _spec, BAD_ACCESS_ADDR);
		return -EINVAL;
	}

	*addr = _addr;
	*offset = _offset;
	*type = _type;
	*len = _len;
	return 0;
}

static int parse_address_spec(const char *spec, unsigned long *addr, int *type,
			      int *len, char **symbol, int *offset)
{
	return __parse_address_spec(spec, addr, type, len, symbol, offset, false);
}

static int __trace_wprobe_create(int argc, const char *argv[])
{
	/*
	 * Argument syntax:
	 *  w[:[GRP/][EVENT]] SPEC
	 *
	 * SPEC:
	 *  [r|w|rw]@[ADDR|SYMBOL[+OFFS]][:LEN]
	 */
	struct traceprobe_parse_context *ctx __free(traceprobe_parse_context) = NULL;
	struct trace_wprobe *tw __free(free_trace_wprobe) = NULL;
	const char *event = NULL, *group = WPROBE_EVENT_SYSTEM;
	const char *tplog __free(trace_probe_log_clear) = NULL;
	char *symbol __free(kfree) = NULL;
	char *gbuf __free(kfree) = NULL;
	char *ebuf __free(kfree) = NULL;
	unsigned long addr;
	int len, type, offset, i;
	int ret;

	if (argv[0][0] != 'w')
		return -ECANCELED;

	tplog = trace_probe_log_init("wprobe", argc, argv);

	if (argc < 2) {
		trace_probe_log_set_index(0);
		trace_probe_log_err(0, NO_ARG_BODY);
		return -EINVAL;
	}

	if (argv[0][1] != '\0') {
		if (argv[0][1] != ':') {
			trace_probe_log_set_index(0);
			trace_probe_log_err(1, WPROBE_NO_MAXACT);
			return -EINVAL;
		}
		event = &argv[0][2];
	}

	trace_probe_log_set_index(1);
	ret = parse_address_spec(argv[1], &addr, &type, &len, &symbol, &offset);
	if (ret < 0)
		return ret;

	trace_probe_log_set_index(0);
	if (event) {
		gbuf = kmalloc(MAX_EVENT_NAME_LEN, GFP_KERNEL);
		if (!gbuf)
			return -ENOMEM;
		ret = traceprobe_parse_event_name(&event, &group, gbuf,
						  event - argv[0]);
		if (ret)
			return ret;
	}

	if (!event) {
		/* Make a new event name */
		ebuf = kmalloc(MAX_EVENT_NAME_LEN, GFP_KERNEL);
		if (!ebuf)
			return -ENOMEM;
		if (symbol)
			snprintf(ebuf, MAX_EVENT_NAME_LEN, "%s", symbol);
		else
			snprintf(ebuf, MAX_EVENT_NAME_LEN, "w_0x%lx", addr);
		sanitize_event_name(ebuf);
		event = ebuf;
	}

	argc -= 2; argv += 2;
	if (argc > MAX_TRACE_ARGS) {
		trace_probe_log_set_index(2);
		trace_probe_log_err(0, TOO_MANY_ARGS);
		return -E2BIG;
	}
	tw = alloc_trace_wprobe(group, event, symbol, offset, addr, len, type, argc);
	if (IS_ERR(tw))
		return PTR_ERR(tw);

	ctx = kzalloc_obj(*ctx);
	if (!ctx)
		return -ENOMEM;

	ctx->flags = TPARG_FL_KERNEL | TPARG_FL_WPROBE;

	/* parse arguments */
	for (i = 0; i < argc; i++) {
		trace_probe_log_set_index(i + 2);
		ctx->offset = 0;
		ret = traceprobe_parse_probe_arg(&tw->tp, i, argv[i], ctx);
		if (ret)
			return ret;	/* This can be -ENOMEM */
	}

	ret = traceprobe_set_print_fmt(&tw->tp, PROBE_PRINT_NORMAL);
	if (ret < 0)
		return ret;

	ret = register_trace_wprobe_event(tw);
	if (!ret)
		tw = NULL; /* To avoid free */

	return ret;
}

static int trace_wprobe_create(const char *raw_command)
{
	return trace_probe_create(raw_command, __trace_wprobe_create);
}

static int trace_wprobe_release(struct dyn_event *ev)
{
	struct trace_wprobe *tw = to_trace_wprobe(ev);
	int ret = unregister_trace_wprobe(tw);

	if (!ret)
		free_trace_wprobe(tw);
	return ret;
}

static int trace_wprobe_show(struct seq_file *m, struct dyn_event *ev)
{
	struct trace_wprobe *tw = to_trace_wprobe(ev);
	unsigned long addr = trace_wprobe_orig_addr(tw);
	const char *type_str;
	int i, len;

	seq_printf(m, "w:%s/%s", trace_probe_group_name(&tw->tp),
		   trace_probe_name(&tw->tp));

	if (tw->type == HW_BREAKPOINT_R)
		type_str = "r";
	else if (tw->type == HW_BREAKPOINT_W)
		type_str = "w";
	else
		type_str = "rw";

	if (tw->len == HW_BREAKPOINT_LEN_1)
		len = 1;
	else if (tw->len == HW_BREAKPOINT_LEN_2)
		len = 2;
	else if (tw->len == HW_BREAKPOINT_LEN_4)
		len = 4;
	else
		len = 8;

	if (tw->symbol) {
		if (tw->offset)
			seq_printf(m, " %s@%s%+d:%d", type_str, tw->symbol,
				   tw->offset, len);
		else
			seq_printf(m, " %s@%s:%d", type_str, tw->symbol, len);
#ifdef CONFIG_WPROBE_TRIGGERS
	} else if (addr == WPROBE_DEFAULT_CLEAR_ADDRESS) {
		seq_printf(m, " %s@-1:%d", type_str, len);
#endif
	} else {
		seq_printf(m, " %s@0x%lx:%d", type_str, addr, len);
	}

	for (i = 0; i < tw->tp.nr_args; i++)
		seq_printf(m, " %s=%s", tw->tp.args[i].name, tw->tp.args[i].comm);
	seq_putc(m, '\n');
	trace_probe_dump_args(m, &tw->tp);

	return 0;
}

static enum cpuhp_state wprobe_hp_state __ro_after_init;

static __init int init_wprobe_trace(void)
{
	int ret;

	ret = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "trace/wprobe:online",
				wprobe_cpu_online, wprobe_cpu_offline);
	if (ret < 0)
		return ret;

	wprobe_hp_state = ret;

	ret = dyn_event_register(&trace_wprobe_ops);
	if (ret)
		cpuhp_remove_state(wprobe_hp_state);

	return ret;
}
fs_initcall(init_wprobe_trace);

#ifdef CONFIG_WPROBE_TRIGGERS

#define SET_WPROBE_STR		"set_wprobe"
#define CLEAR_WPROBE_STR	"clear_wprobe"
#define wprobe_trigger_log_err(file, glob, offs, err) \
	tracing_log_err((file)->tr, "wprobe_trigger", glob, \
			trace_probe_err_text, TP_ERR_##err, offs)

struct wprobe_trigger_data {
	struct trace_event_file	*file;
	struct trace_wprobe	*tw;
	int			offset;
	long			adjust;
	const char		*field;
	bool			clear;
};

static DEFINE_PER_CPU(bool, wprobe_trigger_busy);

static bool __wprobe_count_func(struct event_trigger_data *data,
				unsigned long addr)
{
	struct wprobe_trigger_data *wprobe_data = data->private_data;
	struct trace_wprobe *tw = wprobe_data->tw;
	unsigned long cur_addr;

	if (atomic_read(&tw->work_pending))
		return false;

	cur_addr = READ_ONCE(tw->addr);

	if (!wprobe_data->clear) {
		if (cur_addr != WPROBE_DEFAULT_CLEAR_ADDRESS)
			return false;
		if (!trace_wprobe_is_valid_addr(addr, tw->len))
			return false;
	} else {
		if (cur_addr == WPROBE_DEFAULT_CLEAR_ADDRESS)
			return false;
		if (wprobe_data->field && cur_addr != addr)
			return false;
	}

	return true;
}

static bool wprobe_count_func(struct event_trigger_data *data,
			      struct trace_buffer *buffer, void *rec,
			      struct ring_buffer_event *event)
{
	struct wprobe_trigger_data *wprobe_data = data->private_data;
	struct trace_wprobe *tw = wprobe_data->tw;
	unsigned long addr = 0;

	if (in_nmi())
		return false;

	if (this_cpu_read(wprobe_trigger_busy)) {
		atomic_inc(&tw->missed);
		return false;
	}

	if (!data->count)
		return false;

	if (wprobe_data->field) {
		if (!rec)
			return false;
		addr = *(unsigned long *)((char *)rec + wprobe_data->offset);
		addr += wprobe_data->adjust;
	}

	/*
	 * Pre-check locklessly whether the wprobe can accept this trigger.
	 * If the probe is already busy, record it as missed and do not invoke
	 * wprobe_trigger(). Note that data->count is not decremented here;
	 * it is decremented under tw->lock in wprobe_trigger() to ensure
	 * count budget is only consumed when the hardware update succeeds.
	 */
	if (!__wprobe_count_func(data, addr)) {
		atomic_inc(&tw->missed);
		return false;
	}

	return true;
}

static void wprobe_trigger(struct event_trigger_data *data,
			   struct trace_buffer *buffer,  void *rec,
			   struct ring_buffer_event *event)
{
	struct wprobe_trigger_data *wprobe_data = data->private_data;
	struct trace_wprobe *tw = wprobe_data->tw;
	unsigned long target_addr, addr = 0, flags;
	bool queue_work = false;

	if (in_nmi())
		return;

	if (wprobe_data->field) {
		if (!rec)
			return;
		addr = *(unsigned long *)((char *)rec + wprobe_data->offset);
		addr += wprobe_data->adjust;
	}

	/*
	 * Guard against reentrancy on the local CPU. Nested events can fire
	 * from inside trace_wprobe_update_local() (e.g., fprobe) or from
	 * irq_work_queue() (e.g., msr:write_msr on x2APIC) and would
	 * otherwise self-deadlock on tw->lock.
	 */
	local_irq_save(flags);
	if (__this_cpu_read(wprobe_trigger_busy)) {
		atomic_inc(&tw->missed);
		local_irq_restore(flags);
		return;
	}
	__this_cpu_write(wprobe_trigger_busy, true);

	raw_spin_lock(&tw->lock);

	if (!__wprobe_count_func(data, addr)) {
		atomic_inc(&tw->missed);
		goto out;
	}

	/*
	 * For counted triggers, verify data->count is still available under
	 * tw->lock to prevent concurrent executions from exceeding the limit.
	 */
	if ((data->flags & EVENT_TRIGGER_FL_COUNT) && !data->count)
		goto out;

	target_addr = wprobe_data->clear ? WPROBE_DEFAULT_CLEAR_ADDRESS : addr;

	/*
	 * Try updating the hardware breakpoint on the local CPU first.
	 * If this fails, skip updating tw->addr and do not queue irq_work.
	 * Note that this wprobe will not be traced until tw_addr is updated.
	 * (e.g. NMI happens on this CPU.)
	 */
	if (trace_wprobe_update_local(tw, target_addr)) {
		atomic_inc(&tw->missed);
		goto out;
	}

	/*
	 * Decrement data->count here under tw->lock only after the local
	 * hardware breakpoint has been successfully updated. This avoids:
	 * 1) Consuming count on trigger attempts that failed/missed.
	 * 2) Race windows where concurrent CPUs decrement count and underflow
	 *    to -1 (unlimited).
	 */
	if (data->flags & EVENT_TRIGGER_FL_COUNT) {
		if (data->count > 0)
			(data->count)--;
	}

	WRITE_ONCE(tw->addr, target_addr);
	if (!wprobe_data->clear)
		clear_bit(EVENT_FILE_FL_SOFT_DISABLED_BIT, &wprobe_data->file->flags);
	else
		set_bit(EVENT_FILE_FL_SOFT_DISABLED_BIT, &wprobe_data->file->flags);

	/*
	 * For other CPUs, kick irq_work to asynchronously propagate
	 * the new address after dropping tw->lock.
	 */
	if (num_online_cpus() > 1) {
		atomic_set(&tw->work_pending, 1);
		queue_work = true;
	}

out:
	raw_spin_unlock(&tw->lock);
	if (queue_work)
		irq_work_queue(&tw->irq_work);
	__this_cpu_write(wprobe_trigger_busy, false);
	local_irq_restore(flags);
}

static void free_wprobe_trigger_data(struct wprobe_trigger_data *wprobe_data)
{
	if (wprobe_data) {
		kfree(wprobe_data->field);
		kfree(wprobe_data);
	}
}

static void free_private_wprobe_trigger_data(struct event_trigger_data *data)
{
	free_wprobe_trigger_data(data->private_data);
}

static int wprobe_trigger_print(struct seq_file *m,
			       struct event_trigger_data *data)
{
	struct wprobe_trigger_data *wprobe_data = data->private_data;
	int missed = atomic_read(&wprobe_data->tw->missed);

	if (wprobe_data->clear) {
		seq_printf(m, "%s:%s", CLEAR_WPROBE_STR,
			   trace_event_name(wprobe_data->file->event_call));
		if (wprobe_data->field) {
			seq_printf(m, ":%s%+ld",
				   wprobe_data->field, wprobe_data->adjust);
		}
	} else {
		seq_printf(m, "%s:%s:%s%+ld", SET_WPROBE_STR,
			   trace_event_name(wprobe_data->file->event_call),
			   wprobe_data->field, wprobe_data->adjust);
	}

	if (data->count == -1)
		seq_puts(m, ":unlimited");
	else
		seq_printf(m, ":count=%ld", data->count);

	if (data->filter_str)
		seq_printf(m, " if %s", data->filter_str);

	if (missed)
		seq_printf(m, " # missed: %d", missed);

	seq_putc(m, '\n');

	return 0;
}

static struct wprobe_trigger_data *
wprobe_trigger_alloc(struct trace_wprobe *tw, struct trace_event_file *file,
		     bool clear)
{
	struct wprobe_trigger_data *wprobe_data;

	wprobe_data = kzalloc_obj(*wprobe_data);
	if (!wprobe_data)
		return NULL;

	wprobe_data->tw = tw;
	wprobe_data->clear = clear;
	wprobe_data->file = file;

	return wprobe_data;
}

static void wprobe_trigger_free(struct event_trigger_data *data)
{
	struct wprobe_trigger_data *wprobe_data = data->private_data;
	struct trace_wprobe *tw = wprobe_data->tw;

	if (WARN_ON_ONCE(data->ref <= 0))
		return;

	data->ref--;
	if (!data->ref) {
		tw->trigger_ref--;
		if (tw->trigger_ref > 0) {
			/*
			 * Other triggers remain attached to this wprobe, so
			 * tw->bp_event and the event reference stay alive.
			 * Batch-free trigger data asynchronously via
			 * trigger_kthread; free_private_wprobe_trigger_data()
			 * does not touch tw or file.
			 */
			trace_event_enable_disable(wprobe_data->file, 0, 1);
			trigger_data_free(data);
			return;
		}

		/*
		 * Last trigger on this wprobe: synchronize once so all
		 * in-flight wprobe_trigger() callbacks exit before tearing
		 * down tw->bp_event and releasing the dynamic event ref.
		 */
		tw->trigger_file = NULL;
		if (rcu_access_pointer(data->filter) && data->cmd_ops->set_filter)
			data->cmd_ops->set_filter(NULL, data, NULL);
		else if (system_state != SYSTEM_BOOTING)
			tracepoint_synchronize_unregister();

		/*
		 * Force-disable the wprobe event when its last trigger is
		 * removed so scarce hardware debug registers are released and
		 * the watchpoint does not stay armed on a trigger-captured
		 * dynamic address.
		 */
		set_bit(EVENT_FILE_FL_SOFT_DISABLED_BIT,
			&wprobe_data->file->flags);
		trace_event_enable_disable(wprobe_data->file, 0, 1);

		/*
		 * If another soft-mode user (e.g. a trigger attached to this
		 * wprobe event itself in the same instance) kept sm_ref > 0
		 * and tw->bp_event alive, flush pending updates and reset the
		 * hardware breakpoint address back to tw->orig_addr.
		 */
		if (READ_ONCE(tw->bp_event)) {
			irq_work_sync(&tw->irq_work);
			cancel_work_sync(&tw->work);
			atomic_set(&tw->work_pending, 0);
			WRITE_ONCE(tw->addr, tw->orig_addr);
			cpus_read_lock();
			on_each_cpu(wprobe_smp_update_func, tw, true);
			cpus_read_unlock();
		}

		trace_event_put_ref(trace_probe_event_call(&tw->tp));
		free_wprobe_trigger_data(wprobe_data);
		kfree(data);
	}
}

#ifdef CONFIG_PROBE_EVENTS_BTF_ARGS

static int get_offset_of_field(struct btf *btf, const struct btf_type *type, char *field_name)
{
	const struct btf_member *field;
	const struct btf_type *container;
	int bitoffs = 0;
	u32 anon_offs;
	char *next;

	do {
		next = strchr(field_name, '.');
		if (next)
			*next++ = '\0';

		anon_offs = 0;
		/*
		 * btf_find_struct_member() returns the actual containing
		 * structure/union type in @container (which can be an
		 * inner anonymous struct/union rather than @type).
		 */
		field = btf_find_struct_member(btf, type, field_name, &anon_offs, &container);
		if (IS_ERR_OR_NULL(field))
			return -ENOENT;

		if (btf_type_kflag(container)) {
			/* Reject bitfield member access */
			if (BTF_MEMBER_BITFIELD_SIZE(field->offset))
				return -EINVAL;
			bitoffs += anon_offs + BTF_MEMBER_BIT_OFFSET(field->offset);
		} else {
			bitoffs += anon_offs + field->offset;
		}

		field_name = next;
		if (next) {
			type = btf_type_skip_modifiers(btf, field->type, NULL);
			if (!type)
				return -ENOENT;
		}
	} while (next);

	if (bitoffs % BITS_PER_BYTE)
		return -EINVAL;

	return bitoffs / BITS_PER_BYTE;
}

/* btf_put(NULL) is acceptable. */
DEFINE_FREE(btf_put, struct btf *, btf_put(_T))

/* parse typecast: (TYPE[,ASGN])EVENT_FIELD->FIELD[.SUBFIELD...][+-OFFS] and set adjust. */
static int wprobe_trigger_typecast_parse(char *field_str,
					 struct trace_event_file *file,
					 struct wprobe_trigger_data *wprobe_data,
					 const char *orig_cmd, int base_offset)
{
	struct btf *btf __free(btf_put) = NULL;
	char *buf __free(kfree) = NULL;
	struct ftrace_event_field *field;
	const struct btf_type *type;
	char *assign_field;
	char *event_field;
	char *type_field;
	char *type_name;
	char *offs;
	long val = 0;
	int event_field_offset;
	int id, adjust;

	buf = kstrdup(field_str, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	type_name = buf + 1;
	event_field = strchr(type_name, ')');
	if (!event_field) {
		wprobe_trigger_log_err(file, orig_cmd,
				       base_offset + (type_name - buf),
				       DEREF_OPEN_BRACE);
		return -EINVAL;
	}
	*event_field++ = '\0';

	/* Check the optional assign field. */
	assign_field = strchr(type_name, ',');
	if (assign_field)
		*assign_field++ = '\0';

	/* Get the type field name. */
	type_field = strstr(event_field, "->");
	if (!type_field) {
		wprobe_trigger_log_err(file, orig_cmd,
				       base_offset + (event_field - buf),
				       TYPECAST_REQ_FIELD);
		return -EINVAL;
	}
	*type_field = '\0';
	type_field += 2;

	offs = strpbrk(type_field, "+-");
	if (offs) {
		if (kstrtol(offs, 0, &val) < 0) {
			wprobe_trigger_log_err(file, orig_cmd,
					       base_offset + (offs - buf),
					       BAD_DEREF_OFFS);
			return -EINVAL;
		}
		*offs = '\0';
	}

	/* find type from BTF */
	id = bpf_find_btf_id(type_name, BTF_KIND_STRUCT, &btf);
	if (id < 0) {
		wprobe_trigger_log_err(file, orig_cmd,
				       base_offset + (type_name - buf),
				       BAD_BTF_TID);
		return id;
	}

	type = btf_type_by_id(btf, id);
	if (!type) {
		wprobe_trigger_log_err(file, orig_cmd,
				       base_offset + (type_name - buf),
				       BAD_BTF_TID);
		return -EINVAL;
	}

	adjust = get_offset_of_field(btf, type, type_field);
	if (adjust < 0) {
		wprobe_trigger_log_err(file, orig_cmd,
				       base_offset + (type_field - buf),
				       NO_BTF_FIELD);
		return adjust;
	}
	wprobe_data->adjust = adjust + val;

	if (assign_field) {
		/* assign_field should be a struct field */
		adjust = get_offset_of_field(btf, type, assign_field);
		if (adjust < 0) {
			wprobe_trigger_log_err(file, orig_cmd,
					       base_offset + (assign_field - buf),
					       NO_BTF_FIELD);
			return adjust;
		}
		wprobe_data->adjust -= adjust;
	}

	event_field_offset = base_offset + (event_field - buf);
	field = trace_find_event_field(file->event_call, event_field);
	if (!field) {
		wprobe_trigger_log_err(file, orig_cmd, event_field_offset,
				       NO_EVENT_FIELD);
		return -ENOENT;
	}
	if (field->size != sizeof(void *)) {
		wprobe_trigger_log_err(file, orig_cmd, event_field_offset,
				       WPROBE_BAD_FIELD);
		return -ENOEXEC;
	}
	wprobe_data->offset = field->offset;
	wprobe_data->field = kstrdup(event_field, GFP_KERNEL);
	if (!wprobe_data->field)
		return -ENOMEM;

	return 0;
}
#else
static int wprobe_trigger_typecast_parse(char *field_str,
					 struct trace_event_file *file,
					 struct wprobe_trigger_data *wprobe_data,
					 const char *orig_cmd, int base_offset)
{
	wprobe_trigger_log_err(file, orig_cmd, base_offset, NOSUP_BTFARG);
	return -EOPNOTSUPP;
}
#endif /* CONFIG_PROBE_EVENTS_BTF_ARGS */

static int wprobe_trigger_field_parse(char *field_str, struct trace_event_file *file,
					struct wprobe_trigger_data *wprobe_data,
					const char *orig_cmd, int base_offset)
{
	struct ftrace_event_field *field;
	char *offs;

	if (field_str[0] == '(')
		return wprobe_trigger_typecast_parse(field_str, file, wprobe_data,
						     orig_cmd, base_offset);

	offs = strpbrk(field_str, "+-");
	if (offs) {
		long val;

		if (kstrtol(offs, 0, &val) < 0) {
			wprobe_trigger_log_err(file, orig_cmd,
					       base_offset + (offs - field_str),
					       BAD_DEREF_OFFS);
			return -EINVAL;
		}
		wprobe_data->adjust = val;
		*offs = '\0';
	}

	field = trace_find_event_field(file->event_call, field_str);
	if (!field) {
		wprobe_trigger_log_err(file, orig_cmd, base_offset, NO_EVENT_FIELD);
		return -ENOENT;
	}
	if (field->size != sizeof(void *)) {
		wprobe_trigger_log_err(file, orig_cmd, base_offset, WPROBE_BAD_FIELD);
		return -ENOEXEC;
	}
	wprobe_data->offset = field->offset;
	wprobe_data->field = kstrdup(field_str, GFP_KERNEL);
	if (!wprobe_data->field)
		return -ENOMEM;

	return 0;
}

static int wprobe_trigger_cmd_parse(struct event_command *cmd_ops,
				    struct trace_event_file *file,
				    char *glob, char *cmd,
				    char *param_and_filter)
{
	/*
	 * set_wprobe:EVENT:FIELD[+OFFS]
	 * clear_wprobe:EVENT[:FIELD[+OFFS]]
	 */
	struct wprobe_trigger_data *wprobe_data = NULL;
	struct event_trigger_data *trigger_data = NULL;
	struct trace_event_file *wprobe_file;
	struct trace_array *tr = file->tr;
	char *orig_cmd __free(kfree) = NULL;
	char *event_str, *comment;
	bool remove, clear = false;
	struct trace_wprobe *tw;
	char *param, *filter;
	int ret;

	remove = event_trigger_check_remove(glob);

	if (!strcmp(cmd, CLEAR_WPROBE_STR))
		clear = true;

	if (event_trigger_empty_param(param_and_filter)) {
		wprobe_trigger_log_err(file, glob, strlen(glob), WPROBE_NOT_FOUND);
		return -EINVAL;
	}

	/* Recover original trigger string to show the error log correctly. */
	if (cmd[strlen(cmd)] == '\0' && cmd + strlen(cmd) < param_and_filter) {
		size_t cmd_len = strlen(cmd);

		cmd[cmd_len] = (cmd + cmd_len == param_and_filter - 1) ? ':' : ' ';
	}
	comment = strchr(param_and_filter, '#');
	if (comment)
		*comment = '\0';

	orig_cmd = kstrdup(glob, GFP_KERNEL);
	if (!orig_cmd)
		return -ENOMEM;

	if (!*param_and_filter) {
		wprobe_trigger_log_err(file, orig_cmd, param_and_filter - glob,
				       WPROBE_NOT_FOUND);
		return -EINVAL;
	}

	ret = event_trigger_separate_filter(param_and_filter, &param, &filter, true);
	if (ret)
		return ret;

	if (file->event_call->flags & TRACE_EVENT_FL_KPROBE) {
		wprobe_trigger_log_err(file, orig_cmd, 0, WPROBE_ON_KPROBE);
		return -EOPNOTSUPP;
	}

	event_str = strsep(&param, ":");

	/* Find target wprobe */
	tw = find_trace_wprobe(event_str, WPROBE_EVENT_SYSTEM);
	if (!tw) {
		wprobe_trigger_log_err(file, orig_cmd, event_str - glob,
				       WPROBE_NOT_FOUND);
		return -ENOENT;
	}

	wprobe_file = find_event_file(tr, WPROBE_EVENT_SYSTEM, event_str);
	if (!wprobe_file) {
		wprobe_trigger_log_err(file, orig_cmd, event_str - glob,
				       WPROBE_NOT_FOUND);
		return -EINVAL;
	}

	/*
	 * Reject attaching triggers to a manually enabled wprobe, or
	 * sharing one wprobe across different trace instances.
	 */
	if (!remove) {
		if (tw->trigger_ref) {
			if (tw->trigger_file != wprobe_file) {
				wprobe_trigger_log_err(file, orig_cmd,
						       event_str - glob,
						       WPROBE_BUSY);
				return -EBUSY;
			}
		} else if (trace_probe_is_enabled(&tw->tp)) {
			wprobe_trigger_log_err(file, orig_cmd,
					       event_str - glob, WPROBE_BUSY);
			return -EBUSY;
		}
	}

	wprobe_data = wprobe_trigger_alloc(tw, wprobe_file, clear);
	if (!wprobe_data)
		return -ENOMEM;

	/* clear_wprobe does not need field, but can have optional field. */
	if (!clear) {
		char *field_str = strsep(&param, ":");

		if (!field_str) {
			wprobe_trigger_log_err(file, orig_cmd,
					       (event_str - glob) + strlen(event_str),
					       WPROBE_NEED_FIELD);
			ret = -EINVAL;
			goto out_free;
		}
		ret = wprobe_trigger_field_parse(field_str, file, wprobe_data,
						 orig_cmd, field_str - glob);
		if (ret < 0)
			goto out_free;
	} else if (param && (isalpha(param[0]) || param[0] == '_' || param[0] == '(')) {
		if (strncmp(param, "count=", 6) != 0 &&
		    (strcmp(param, "unlimited") != 0 ||
		     trace_find_event_field(file->event_call, "unlimited"))) {
			char *field_str = strsep(&param, ":");

			ret = wprobe_trigger_field_parse(field_str, file,
							 wprobe_data, orig_cmd,
							 field_str - glob);
			if (ret < 0)
				goto out_free;
		}
	}

	if (param) {
		if (!strcmp(param, "unlimited"))
			param = NULL;
		else if (!strncmp(param, "count=", 6))
			param += 6;
	}

	trigger_data = trigger_data_alloc(cmd_ops, cmd, param, wprobe_data);
	if (!trigger_data) {
		ret = -ENOMEM;
		goto out_free;
	}

	trigger_data->private_data_free = free_private_wprobe_trigger_data;

	if (remove) {
		event_trigger_unregister(cmd_ops, file, glob + 1, trigger_data);
		free_wprobe_trigger_data(wprobe_data);
		kfree(trigger_data);
		return 0;
	}

	/* Up the trigger_data count to make sure nothing frees it on failure */
	event_trigger_init(trigger_data);

	ret = event_trigger_parse_num(param, trigger_data);
	if (ret) {
		wprobe_trigger_log_err(file, orig_cmd, param - glob, BAD_IMM);
		goto out_free_trigger;
	}

	ret = event_trigger_set_filter(cmd_ops, file, filter, trigger_data);
	if (ret < 0)
		goto out_free_trigger;

	/*
	 * Take one dynamic event reference and park tw->addr on the dummy
	 * clear address when attaching the first trigger to this wprobe.
	 */
	if (!tw->trigger_ref) {
		if (!trace_event_try_get_ref(wprobe_file->event_call)) {
			ret = -ENODEV;
			goto out_free_trigger;
		}
		WRITE_ONCE(tw->addr, WPROBE_DEFAULT_CLEAR_ADDRESS);
	}

	ret = trace_event_enable_disable(wprobe_file, 1, 1);
	if (ret < 0) {
		if (!tw->trigger_ref)
			WRITE_ONCE(tw->addr, tw->orig_addr);
		goto out_put;
	}

	ret = event_trigger_register(cmd_ops, file, glob, trigger_data);
	if (ret)
		goto out_disable;

	if (!tw->trigger_ref)
		tw->trigger_file = wprobe_file;
	tw->trigger_ref++;

	/* Balance the event_trigger_init() at registration start */
	event_trigger_free(trigger_data);
	return 0;

out_disable:
	trace_event_enable_disable(wprobe_file, 0, 1);
	if (!tw->trigger_ref && !trace_probe_is_enabled(&tw->tp))
		WRITE_ONCE(tw->addr, tw->orig_addr);
out_put:
	if (!tw->trigger_ref)
		trace_event_put_ref(wprobe_file->event_call);
out_free_trigger:
	event_trigger_reset_filter(cmd_ops, trigger_data);
	free_wprobe_trigger_data(wprobe_data);
	kfree(trigger_data);
	return ret;

out_free:
	free_wprobe_trigger_data(wprobe_data);
	return ret;
}

/* Return event_trigger_data if there is a trigger which points the same wprobe */
static struct event_trigger_data *
wprobe_trigger_find_same(struct event_trigger_data *test,
			 struct trace_event_file *file)
{
	struct wprobe_trigger_data *test_wprobe_data = test->private_data;
	struct wprobe_trigger_data *wprobe_data;
	struct event_trigger_data *iter;

	list_for_each_entry(iter, &file->triggers, list) {
		wprobe_data = iter->private_data;
		if (!wprobe_data ||
		    iter->cmd_ops->trigger_type !=
		    test->cmd_ops->trigger_type)
			continue;
		if (wprobe_data->tw == test_wprobe_data->tw &&
		    wprobe_data->clear == test_wprobe_data->clear)
			return iter;
	}
	return NULL;
}

static int wprobe_register_trigger(char *glob,
				   struct event_trigger_data *data,
				   struct trace_event_file *file)
{
	int ret = 0;

	lockdep_assert_held(&event_mutex);

	/* The same wprobe is not accept on the same file (event) */
	if (wprobe_trigger_find_same(data, file))
		return -EEXIST;

	if (data->cmd_ops->init) {
		ret = data->cmd_ops->init(data);
		if (ret < 0)
			return ret;
	}

	list_add_rcu(&data->list, &file->triggers);

	update_cond_flag(file);
	ret = trace_event_trigger_enable_disable(file, 1);
	if (ret < 0) {
		list_del_rcu(&data->list);
		update_cond_flag(file);
		tracepoint_synchronize_unregister();
		if (data->cmd_ops->free)
			data->cmd_ops->free(data);
	}
	return ret;
}

static void wprobe_unregister_trigger(char *glob,
				      struct event_trigger_data *test,
				      struct trace_event_file *file)
{
	struct event_trigger_data *data;

	lockdep_assert_held(&event_mutex);

	data = wprobe_trigger_find_same(test, file);
	if (!data)
		return;

	list_del_rcu(&data->list);
	trace_event_trigger_enable_disable(file, 0);
	update_cond_flag(file);
	if (data->cmd_ops->free)
		data->cmd_ops->free(data);
}

static struct event_command trigger_wprobe_set_cmd = {
	.name			= SET_WPROBE_STR,
	.trigger_type		= ETT_EVENT_WPROBE,
	/* This triggers after when the event is recorded. */
	.flags			= EVENT_CMD_FL_NEEDS_REC,
	.parse			= wprobe_trigger_cmd_parse,
	.reg			= wprobe_register_trigger,
	.unreg			= wprobe_unregister_trigger,
	.set_filter		= set_trigger_filter,
	.trigger		= wprobe_trigger,
	.count_func		= wprobe_count_func,
	.print			= wprobe_trigger_print,
	.init			= event_trigger_init,
	.free			= wprobe_trigger_free,
};

static struct event_command trigger_wprobe_clear_cmd = {
	.name			= CLEAR_WPROBE_STR,
	.trigger_type		= ETT_EVENT_WPROBE,
	/* This triggers after when the event is recorded. */
	.flags			= EVENT_CMD_FL_NEEDS_REC,
	.parse			= wprobe_trigger_cmd_parse,
	.reg			= wprobe_register_trigger,
	.unreg			= wprobe_unregister_trigger,
	.set_filter		= set_trigger_filter,
	.trigger		= wprobe_trigger,
	.count_func		= wprobe_count_func,
	.print			= wprobe_trigger_print,
	.init			= event_trigger_init,
	.free			= wprobe_trigger_free,
};

static __init int init_trigger_wprobe_cmds(void)
{
	int ret;

	ret = register_event_command(&trigger_wprobe_set_cmd);
	if (WARN_ON(ret < 0))
		return ret;
	ret = register_event_command(&trigger_wprobe_clear_cmd);
	if (WARN_ON(ret < 0))
		unregister_event_command(&trigger_wprobe_set_cmd);

	return ret;
}
fs_initcall(init_trigger_wprobe_cmds);
#endif /* CONFIG_WPROBE_TRIGGERS */
