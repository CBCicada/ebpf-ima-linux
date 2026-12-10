/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __IMA_BPF_POLICY_H
#define __IMA_BPF_POLICY_H

#include <linux/bpf.h>
#include <linux/string.h>

static const char * const ima_bpf_attach_names[] = {
#define IMA_BPF_ATTACH_NAME(id) [id] = #id,
	__BPF_ATTACH_TYPE_MAPPER(IMA_BPF_ATTACH_NAME)
#undef IMA_BPF_ATTACH_NAME
};

/* Use the same configuration-dependent program registry as BPF_PROG_LOAD. */
static const char * const ima_bpf_prog_names[__MAX_BPF_PROG_TYPE] = {
#ifdef CONFIG_BPF_SYSCALL
#define BPF_PROG_TYPE(id, ...) \
	[id] = #id,
#define BPF_MAP_TYPE(...)
#define BPF_LINK_TYPE(...)
#include <linux/bpf_types.h>
#undef BPF_PROG_TYPE
#undef BPF_MAP_TYPE
#undef BPF_LINK_TYPE
#endif
};

const char *ima_bpf_prog_type_name(enum bpf_prog_type type);
const char *ima_bpf_keyring_name(enum bpf_sig_keyring ring);

static inline int ima_bpf_prog_type(const char *name)
{
	int i;

	for (i = 1; i < ARRAY_SIZE(ima_bpf_prog_names); i++)
		if (ima_bpf_prog_names[i] && !strcmp(name, ima_bpf_prog_names[i]))
			return i;
	return -EINVAL;
}

#endif /* __IMA_BPF_POLICY_H */
