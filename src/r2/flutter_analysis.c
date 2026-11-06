/* radare2 - MIT - Copyright 2026 - pancake, Ahmeth4n */

#include <r_core.h>
#include <sdb/ht_pp.h>
#include <sdb/ht_up.h>
#include "../../include/r2flutter/dart_app.h"
#include "../../include/r2flutter/dart_dumper.h"
#include "../lib/dart_pool_parse_priv.h"
#include "flutter_analysis.h"

#define DART_ANALYSIS_MAX_REGS 32

R_VEC_TYPE(RVecFlutterEntry, ut64);

typedef DartRecoveryModel FlutterAnalModel;

typedef struct {
	const DartClassInfo *klass;
	const DartFieldInfo *field;
	const DartStringInfo *string;
	const char *type_name;
	ut64 pp_off; // this register is a pool POINTER: PP base + pp_off (from x27 / add)
	bool has_pp_off;
	ut64 pp_slot; // this register holds the VALUE loaded from PP slot pp_slot (object)
	bool has_pp_slot;
} FlutterTrackedValue;

typedef struct {
	st64 offset;
	FlutterTrackedValue value;
} FlutterStackSlot;

typedef struct {
	FlutterTrackedValue regs[DART_ANALYSIS_MAX_REGS];
	RList *stack_slots;
} FlutterAnalState;

typedef struct {
	char regs[4][16];
	int n_regs;
	char mem_base[16];
	st64 mem_disp;
	ut64 imm;
	bool has_mem;
	bool has_imm;
	int etype; // effective op type (x86-64 `mov reg,[mem]` reclassified as LOAD/STORE)
} FlutterOpInfo;

typedef struct {
	ut64 functions;
	ut64 call_xrefs;
	ut64 field_refs;
	ut64 class_refs;
	ut64 type_refs;
	ut64 string_refs;
	ut64 pp_refs;
	ut64 comments;
} FlutterAnalStats;

typedef struct {
	ut64 string_addr;
	char *string_value;
	bool indirect;
} FlutterPpStringRef;

typedef struct {
	HtUP *by_pp_off;
} FlutterPpStringMap;

// Non-string resolution of PP slots (functions, classes, code, ...), so that
// analysis comments can name what a slot holds instead of a bare offset, and
// code/function slots can gain a real xref to their target.
typedef struct {
	char *kind;
	char *name;
	ut64 code_index;
	ut64 value_addr;
} FlutterPpRef;

typedef struct {
	HtUP *by_pp_off; // pp_off -> FlutterPpRef
	HtUP *addr_by_code_index; // code_index -> normalized code address
	ut64 pp_base; // ObjectPool base address, so a [PP, off] load can xref pp_base+off
	bool is_x64; // x86-64 keeps the heap tag in r15, so a [r15, off] offset is one
	// less than the arm64/collector offset; add it back before lookup/xref.
} FlutterPpRefMap;

typedef struct {
	HtUP *seen;
	RVecFlutterEntry *entries;
} FlutterEntryCollector;

static void flutter_stack_slot_free(void *p) {
	free (p);
}

static void flutter_pp_string_ref_free(void *p) {
	FlutterPpStringRef *ref = p;
	free (ref->string_value);
	free (ref);
}

static void flutter_pp_string_bucket_free(HtUPKv *kv) {
	r_list_free (kv->value);
}

static void flutter_pp_string_map_init(FlutterPpStringMap *map) {
	memset (map, 0, sizeof (*map));
	map->by_pp_off = ht_up_new (NULL, flutter_pp_string_bucket_free, NULL);
}

static void flutter_pp_string_map_fini(FlutterPpStringMap *map) {
	if (!map) {
		return;
	}
	ht_up_free (map->by_pp_off);
	memset (map, 0, sizeof (*map));
}

static void flutter_model_fini(FlutterAnalModel *model) {
	dart_recovery_model_fini (model);
}

static void flutter_state_init(FlutterAnalState *state) {
	memset (state, 0, sizeof (*state));
	state->stack_slots = r_list_newf (flutter_stack_slot_free);
}

static void flutter_state_fini(FlutterAnalState *state) {
	if (!state) {
		return;
	}
	r_list_free (state->stack_slots);
	memset (state, 0, sizeof (*state));
}

static ut64 flutter_normalize_code_addr(ut64 addr) {
	return (addr & 1ULL)? addr - 1: addr;
}

static const char *flutter_method_leaf_name(const char *name) {
	if (R_STR_ISEMPTY (name)) {
		return name;
	}
	if (r_str_startswith (name, "dart.method.")) {
		return name + strlen ("dart.method.");
	}
	if (r_str_startswith (name, "method.")) {
		return name + strlen ("method.");
	}
	return name;
}

static bool flutter_flag_is_method(const char *name) {
	return R_STR_ISNOTEMPTY (name) && (r_str_startswith (name, "method.") || r_str_startswith (name, "dart.method."));
}

static bool flutter_reg_is_stack(const char *name) {
	return !strcmp (name, "x15") || !strcmp (name, "sp") || !strcmp (name, "x29") || !strcmp (name, "fp");
}

// Dart's pool pointer (PP): x27 on arm64, r15 on x86-64.
static bool flutter_reg_is_pp(const char *name) {
	return !strcmp (name, "x27") || !strcmp (name, "r15");
}

// x22 is Dart AOT's NULL_REG: it caches Object::null() for the whole program.
static bool flutter_reg_is_null(const char *name) {
	return !strcmp (name, "x22");
}

// The VM lays null, true and false out as adjacent heap objects
// (runtime/vm/pointer_tagging.h): true = null + 4*word_size, false = null +
// 6*word_size. On arm64 AOT the object-alignment word is the 8-byte target word
// regardless of pointer compression, so these are 0x20 / 0x30 on every Dart
// version (verified on cws=8 and cws=4 snapshots).
#define DART_NULL_TRUE_OFFSET 0x20
#define DART_NULL_FALSE_OFFSET 0x30

// Map an x86-64 general-purpose register name (64/32-bit) to a stable slot. Dart
// AOT on x64 uses the same tracker; names never collide with arm64 (x/w vs
// r/rXX), and a single binary is one arch, so sharing the 0..15 slot space is
// safe.
static int flutter_x64_reg_index(const char *name) {
	static const char *const names[16] = {
		"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
		"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
	};
	static const char *const names32[16] = {
		"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
		"r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"
	};
	int i;
	for (i = 0; i < 16; i++) {
		if (!strcmp (name, names[i]) || !strcmp (name, names32[i])) {
			return i;
		}
	}
	return -1;
}

static int flutter_reg_index(const char *name) {
	if (R_STR_ISEMPTY (name)) {
		return -1;
	}
	if (!strcmp (name, "fp") || !strcmp (name, "x29")) {
		return 29;
	}
	if (!strcmp (name, "lr") || !strcmp (name, "x30")) {
		return 30;
	}
	if ((name[0] == 'x' || name[0] == 'w') && isdigit ((ut8)name[1])) {
		int idx = atoi (name + 1);
		if (idx >= 0 && idx < DART_ANALYSIS_MAX_REGS) {
			return idx;
		}
	}
	if (name[0] == 'r' || name[0] == 'e') {
		return flutter_x64_reg_index (name);
	}
	return -1;
}

static const DartStringInfo *flutter_model_find_string_by_value(FlutterAnalModel *model, const char *value) {
	return dart_recovery_model_string_by_value (model, value);
}

static const DartStringInfo *flutter_model_find_string_by_addr(FlutterAnalModel *model, ut64 addr) {
	return dart_recovery_model_string_by_addr (model, addr);
}

static const DartClassInfo *flutter_model_find_class(FlutterAnalModel *model, const char *name) {
	return dart_recovery_model_class_by_name (model, name);
}

static const DartMethodInfo *flutter_model_find_method(FlutterAnalModel *model, ut64 addr) {
	return dart_recovery_model_method_by_addr (model, addr);
}

static RFlagItem *flutter_get_flag_at(RCore *core, ut64 addr) {
	if (!core || !core->flags || !addr) {
		return NULL;
	}
	RFlagItem *fi = r_flag_get_in (core->flags, addr);
	if (!fi && ! (addr & 1ULL)) {
		fi = r_flag_get_in (core->flags, addr + 1);
	}
	return fi;
}

static const DartFieldInfo *flutter_class_find_field(const DartClassInfo *ci, ut32 off) {
	if (!ci || !ci->fields) {
		return NULL;
	}
	RListIter *it;
	DartFieldInfo *fi;
	r_list_foreach (ci->fields, it, fi) {
		if (fi && fi->offset == off) {
			return fi;
		}
	}
	return NULL;
}

static FlutterStackSlot *flutter_state_get_stack_slot(FlutterAnalState *state, st64 off) {
	if (!state) {
		return NULL;
	}
	RListIter *it;
	FlutterStackSlot *slot;
	r_list_foreach (state->stack_slots, it, slot) {
		if (slot && slot->offset == off) {
			return slot;
		}
	}
	return NULL;
}

static void flutter_state_set_stack_slot(FlutterAnalState *state, st64 off, const FlutterTrackedValue *value) {
	if (!state || !value) {
		return;
	}
	FlutterStackSlot *slot = flutter_state_get_stack_slot (state, off);
	if (!slot) {
		slot = R_NEW0 (FlutterStackSlot);
		slot->offset = off;
		r_list_append (state->stack_slots, slot);
	}
	slot->value = *value;
}

static void flutter_state_clobber_callers(FlutterAnalState *state) {
	if (!state) {
		return;
	}
	for (int i = 0; i <= 18 && i < DART_ANALYSIS_MAX_REGS; i++) {
		memset (&state->regs[i], 0, sizeof (state->regs[i]));
	}
	memset (&state->regs[30], 0, sizeof (state->regs[30]));
}

static bool flutter_parse_shifted_imm(const char *line, ut64 *imm) {
	if (R_STR_ISEMPTY (line) || !imm) {
		return false;
	}
	const char *lsl = strstr (line, "lsl");
	if (!lsl) {
		return false;
	}
	// RArchValue.imm may already include the shift (depending on the ARM
	// decoder). Read the unshifted third operand before applying it once.
	const char *arg = strchr (line, ',');
	arg = arg? strchr (arg + 1, ','): NULL;
	if (!arg || arg >= lsl) {
		return false;
	}
	arg++;
	while (isspace ((ut8)*arg) || *arg == '#') {
		arg++;
	}
	char *end;
	ut64 value = strtoull (arg, &end, 0);
	if (end == arg) {
		return false;
	}
	const char *p = lsl + 3;
	while (isspace ((ut8)*p)) {
		p++;
	}
	if (*p == '#') {
		p++;
	}
	if (!isdigit ((ut8)*p)) {
		return false;
	}
	ut64 shift = strtoull (p, NULL, 0);
	if (shift >= 64) {
		return false;
	}
	*imm = value << shift;
	return true;
}

static void flutter_opinfo_add_reg(FlutterOpInfo *info, const char *reg) {
	if (R_STR_ISEMPTY (reg) || info->n_regs >= (int)R_ARRAY_SIZE (info->regs)) {
		return;
	}
	r_str_ncpy (info->regs[info->n_regs], reg, sizeof (info->regs[0]));
	info->n_regs++;
}

static void flutter_opinfo_add_value(FlutterOpInfo *info, const RArchValue *value, bool add_reg) {
	if (!value) {
		return;
	}
	if (add_reg && R_STR_ISNOTEMPTY (value->reg)) {
		flutter_opinfo_add_reg (info, value->reg);
	}
	if (value->imm) {
		info->imm = (ut64)value->imm;
		info->has_imm = true;
	}
}

static void flutter_parse_mem_operand(const char *line, FlutterOpInfo *info) {
	const char *p = R_STR_ISNOTEMPTY (line)? strchr (line, '['): NULL;
	if (!p) {
		return;
	}
	p++;
	while (isspace ((ut8)*p)) {
		p++;
	}
	const char *reg = p;
	while (isalnum ((ut8)*p) || *p == '_') {
		p++;
	}
	const size_t reg_len = p - reg;
	if (!reg_len || reg_len >= sizeof (info->mem_base)) {
		return;
	}
	memcpy (info->mem_base, reg, reg_len);
	info->mem_base[reg_len] = '\0';
	info->has_mem = true;
	while (isspace ((ut8)*p)) {
		p++;
	}
	// arm64 writes `[x27, 0x610]`, x86-64 writes `[r15 + 0x610]`.
	if (*p != ',' && *p != '+') {
		return;
	}
	p++;
	while (isspace ((ut8)*p) || *p == '#') {
		p++;
	}
	char *end = NULL;
	st64 disp = (st64)strtoll (p, &end, 0);
	if (end != p) {
		info->mem_disp = disp;
	}
}

static void flutter_parse_first_operand_reg(const char *line, FlutterOpInfo *info) {
	const char *p = R_STR_ISNOTEMPTY (line)? strchr (line, ' '): NULL;
	if (!p) {
		return;
	}
	while (isspace ((ut8)*p)) {
		p++;
	}
	const char *reg = p;
	while (isalnum ((ut8)*p) || *p == '_') {
		p++;
	}
	const size_t reg_len = p - reg;
	if (!reg_len || reg_len >= sizeof (info->regs[0])) {
		return;
	}
	char name[sizeof (info->regs[0])];
	memcpy (name, reg, reg_len);
	name[reg_len] = '\0';
	flutter_opinfo_add_reg (info, name);
}

static bool flutter_parse_opinfo(const RAnalOp *op, FlutterOpInfo *info) {
	if (!op || !info) {
		return false;
	}
	memset (info, 0, sizeof (*info));
	int type = op->type & R_ANAL_OP_TYPE_MASK;
	// x86-64 types a memory load/store as MOV; reclassify `mov reg, [mem]` as a
	// LOAD and `mov [mem], reg` as a STORE by where the brackets sit relative to
	// the operand separator, so the arm64-shaped load/store logic applies.
	if (type == R_ANAL_OP_TYPE_MOV && R_STR_ISNOTEMPTY (op->mnemonic)) {
		const char *br = strchr (op->mnemonic, '[');
		const char *comma = strchr (op->mnemonic, ',');
		if (br && comma) {
			type = br > comma? R_ANAL_OP_TYPE_LOAD: R_ANAL_OP_TYPE_STORE;
		}
	}
	info->etype = type;
	const RArchValue *value = RVecRArchValue_at (&op->dsts, 0);
	if (type != R_ANAL_OP_TYPE_STORE) {
		flutter_opinfo_add_value (info, value, true);
	}
	const RArchValue *src;
	R_VEC_FOREACH (&op->srcs, src) {
		const bool add_reg = type != R_ANAL_OP_TYPE_LOAD;
		flutter_opinfo_add_value (info, src, add_reg);
	}
	if (type == R_ANAL_OP_TYPE_LOAD || type == R_ANAL_OP_TYPE_STORE) {
		flutter_parse_mem_operand (op->mnemonic, info);
	}
	if (type == R_ANAL_OP_TYPE_STORE && info->n_regs == 0) {
		flutter_parse_first_operand_reg (op->mnemonic, info);
	}
	if (!info->has_imm && type == R_ANAL_OP_TYPE_ADD && op->val) {
		info->imm = op->val;
		info->has_imm = true;
	}
	if (info->n_regs == 0 && (type == R_ANAL_OP_TYPE_RCALL || type == R_ANAL_OP_TYPE_UCALL || type == R_ANAL_OP_TYPE_ICALL || type == R_ANAL_OP_TYPE_IRCALL)) {
		flutter_parse_first_operand_reg (op->mnemonic, info);
	}
	if (type == R_ANAL_OP_TYPE_ADD && info->has_imm && R_STR_ISNOTEMPTY (op->mnemonic)) {
		(void)flutter_parse_shifted_imm (op->mnemonic, &info->imm);
	}
	return info->n_regs > 0 || info->has_mem || info->has_imm;
}

static char *flutter_build_flag_name(const char *prefix, const char *name, ut64 addr) {
	if (R_STR_ISEMPTY (prefix) || R_STR_ISEMPTY (name)) {
		return NULL;
	}
	char *tmp = r_str_newf ("%s.%s", prefix, name);
	r_name_filter (tmp, 0);
	if (addr != UT64_MAX) {
		char *with_addr = r_str_newf ("%s.0x%" PFMT64x, tmp, addr);
		free (tmp);
		r_name_filter (with_addr, 0);
		return with_addr;
	}
	return tmp;
}

static void flutter_set_flag(RCore *core, const char *prefix, const char *name, ut64 addr, ut32 size, bool force_addr_suffix) {
	if (!core || !core->flags || !addr || R_STR_ISEMPTY (prefix) || R_STR_ISEMPTY (name)) {
		return;
	}
	char *flag_name = flutter_build_flag_name (prefix, name, force_addr_suffix? addr: UT64_MAX);
	RFlagItem *fi = r_flag_get (core->flags, flag_name);
	if (fi && fi->addr != addr) {
		free (flag_name);
		flag_name = flutter_build_flag_name (prefix, name, addr);
	}
	r_flag_set (core->flags, flag_name, addr, size);
	free (flag_name);
}

static bool flutter_append_comment(RCore *core, ut64 addr, const char *msg, FlutterAnalStats *stats) {
	if (!core || !core->anal || !addr || R_STR_ISEMPTY (msg)) {
		return false;
	}
	const char *old = r_meta_get_string (core->anal, R_META_TYPE_COMMENT, addr);
	if (R_STR_ISNOTEMPTY (old) && strstr (old, msg)) {
		return false;
	}
	char *merged = old? r_str_newf ("%s | %s", old, msg): strdup (msg);
	if (!merged) {
		return false;
	}
	bool ok = r_meta_set_string (core->anal, R_META_TYPE_COMMENT, addr, merged);
	free (merged);
	if (ok && stats) {
		stats->comments++;
	}
	return ok;
}

static void flutter_add_ref(RCore *core, ut64 from, ut64 to, RAnalRefType type) {
	if (!core || !core->anal || !from || !to) {
		return;
	}
	r_anal_xrefs_set (core->anal, from, to, type);
}

// Annotate the Dart NULL_REG (x22) idioms so booleans and null checks read
// clearly: `add d, x22, #0x20/#0x30` materialises true/false, `mov d, x22`
// loads null, and a compare against x22 is a null check.
static void flutter_annotate_null_reg(RCore *core, ut64 at, int optype, const FlutterOpInfo *info, FlutterAnalStats *stats) {
	if (!core || !info) {
		return;
	}
	if (optype == R_ANAL_OP_TYPE_ADD && info->n_regs >= 2 && info->has_imm && flutter_reg_is_null (info->regs[1])) {
		const char *b = info->imm == DART_NULL_TRUE_OFFSET? "true": info->imm == DART_NULL_FALSE_OFFSET? "false": NULL;
		if (b) {
			char *msg = r_str_newf ("dart: %s", b);
			flutter_append_comment (core, at, msg, stats);
			free (msg);
		}
		return;
	}
	if (optype == R_ANAL_OP_TYPE_MOV && info->n_regs >= 2 && flutter_reg_is_null (info->regs[1])) {
		flutter_append_comment (core, at, "dart: null", stats);
		return;
	}
	if (optype == R_ANAL_OP_TYPE_CMP) {
		int i;
		for (i = 0; i < info->n_regs; i++) {
			if (flutter_reg_is_null (info->regs[i])) {
				flutter_append_comment (core, at, "dart: compare with null", stats);
				return;
			}
		}
	}
}

static bool flutter_model_load(FlutterAnalModel *model, RCore *core, DartCtx *dctx) {
	if (!model || !core || !dctx) {
		return false;
	}
	DartCtx ctx = *dctx;
	ctx.core = core;
	dart_recovery_model_load (&ctx, model, DART_RECOVERY_STRINGS | DART_RECOVERY_CLASSES | DART_RECOVERY_CLASS_FIELDS | DART_RECOVERY_METHOD_INDEX | DART_RECOVERY_IT);
	if (!model->strings || !model->classes) {
		flutter_model_fini (model);
		return false;
	}
	return true;
}

static void flutter_pp_string_map_add(FlutterPpStringMap *map, const ModernPoolStrRef *info) {
	if (!map || !map->by_pp_off || !info || R_STR_ISEMPTY (info->string_value) || !info->string_addr) {
		return;
	}
	RList *refs = ht_up_find (map->by_pp_off, info->pp_offset, NULL);
	if (!refs) {
		refs = r_list_newf (flutter_pp_string_ref_free);
		ht_up_insert (map->by_pp_off, info->pp_offset, refs);
	}
	RListIter *it;
	FlutterPpStringRef *existing;
	r_list_foreach (refs, it, existing) {
		if (existing->string_addr == info->string_addr) {
			return;
		}
	}
	FlutterPpStringRef *ref = R_NEW0 (FlutterPpStringRef);
	ref->string_addr = info->string_addr;
	ref->string_value = strdup (info->string_value);
	ref->indirect = strcmp (info->target_kind, "object_pool.entry") != 0;
	r_list_append (refs, ref);
}

static void flutter_pp_string_ref_cb(const ModernPoolStrRef *info, void *user) {
	flutter_pp_string_map_add (user, info);
}

static bool flutter_collect_pp_strings_from_snapshot(DartCtx *ctx, ut64 snapshot_base, HtUP *wanted, FlutterPpStringMap *map) {
	if (!ctx || !snapshot_base || !map) {
		return false;
	}
	DartSnapshotHeader sh = { 0 };
	if (!dart_snapshot_header_read (ctx, snapshot_base, &sh) || !sh.ok) {
		return false;
	}
	const ModernReq req = {
		.ctx = ctx,
		.cluster_start = sh.cluster_start,
		.cluster_end = snapshot_base + sh.total_len,
		.num_clusters = sh.nc,
		.num_base_objects = sh.nb,
};
	return modern_collect_pool_value_strrefs (&req, wanted, flutter_pp_string_ref_cb, map);
}

static void flutter_pp_string_map_load(DartCtx *ctx, HtUP *wanted, FlutterPpStringMap *map) {
	if (!ctx || !map || find_snapshots (ctx) != 0) {
		return;
	}
	// When we init the layout here it may live in layout_tmp (a stack buffer)
	// with dart_ctx_init_layout returning NULL. We must still clear ctx->layout
	// on the way out, or a later consumer would dereference a dangling pointer.
	DartVerLayout layout_tmp;
	bool layout_ours = !ctx->layout;
	DartVerLayout *layout_owned = layout_ours? dart_ctx_init_layout (ctx, &layout_tmp): NULL;
	if (!flutter_collect_pp_strings_from_snapshot (ctx, ctx->iso_data, wanted, map)) {
		flutter_collect_pp_strings_from_snapshot (ctx, ctx->vm_data, wanted, map);
	}
	if (layout_ours) {
		dart_ctx_fini_layout (ctx, layout_owned);
	}
}

static RList *flutter_pp_string_map_get(FlutterPpStringMap *map, ut64 pp_off) {
	return map && map->by_pp_off? ht_up_find (map->by_pp_off, pp_off, NULL): NULL;
}

static void flutter_pp_ref_free(HtUPKv *kv) {
	FlutterPpRef *ref = kv->value;
	free (ref->kind);
	free (ref->name);
	free (ref);
}

static void flutter_pp_ref_map_init(FlutterPpRefMap *map) {
	memset (map, 0, sizeof (*map));
	map->by_pp_off = ht_up_new (NULL, flutter_pp_ref_free, NULL);
	map->addr_by_code_index = ht_up_new0 ();
}

static void flutter_pp_ref_map_fini(FlutterPpRefMap *map) {
	if (!map) {
		return;
	}
	ht_up_free (map->by_pp_off);
	ht_up_free (map->addr_by_code_index);
	memset (map, 0, sizeof (*map));
}

static void flutter_pp_ref_cb(const ModernPoolRefInfo *info, void *user) {
	FlutterPpRefMap *map = user;
	if (!map || !map->by_pp_off || !info || R_STR_ISEMPTY (info->kind)) {
		return;
	}
	// Strings are handled by the dedicated string map; skip them here so the
	// two maps stay cheap and the string path keeps priority.
	if (!strcmp (info->kind, "string") || ht_up_find (map->by_pp_off, info->pp_offset, NULL)) {
		return;
	}
	FlutterPpRef *ref = R_NEW0 (FlutterPpRef);
	ref->kind = strdup (info->kind);
	ref->name = R_STR_ISNOTEMPTY (info->name)? strdup (info->name): NULL;
	ref->code_index = info->code_index;
	ref->value_addr = info->value_addr;
	ht_up_insert (map->by_pp_off, info->pp_offset, ref);
}

static void flutter_pp_ref_map_load(DartCtx *ctx, FlutterPpRefMap *map) {
	if (!ctx || !map || find_snapshots (ctx) != 0) {
		return;
	}
	// See flutter_pp_string_map_load: clear ctx->layout on exit when we init it,
	// since it may point at the stack buffer layout_tmp.
	DartVerLayout layout_tmp;
	bool layout_ours = !ctx->layout;
	DartVerLayout *layout_owned = layout_ours? dart_ctx_init_layout (ctx, &layout_tmp): NULL;
	// The ObjectPool lives in the isolate snapshot; fall back to the VM snapshot
	// like flutter_pp_string_map_load does.
	const ut64 bases[2] = { ctx->iso_data, ctx->vm_data };
	for (int i = 0; i < 2; i++) {
		ut64 snapshot_base = bases[i];
		DartSnapshotHeader sh = { 0 };
		if (!snapshot_base || !dart_snapshot_header_read (ctx, snapshot_base, &sh) || !sh.ok) {
			continue;
		}
		const ModernReq req = {
			.ctx = ctx,
			.cluster_start = sh.cluster_start,
			.cluster_end = snapshot_base + sh.total_len,
			.num_clusters = sh.nc,
			.num_base_objects = sh.nb,
};
		if (modern_collect_direct_pool_refs (&req, flutter_pp_ref_cb, map)) {
			break;
		}
	}
	// Map code_index -> entrypoint address via the instruction table, so a
	// code/function slot can be xref'd to its real target.
	RVecDartInstructionTableEntry *entries = dart_pool_extract_instruction_table (ctx);
	if (entries) {
		DartInstructionTableEntry *entry;
		R_VEC_FOREACH (entries, entry) {
			if (!entry->has_code || !entry->address) {
				continue;
			}
			// Strip the low Thumb/tag bit, matching dart_app's code-addr normalization.
			ut64 addr = (entry->address & 1ULL)? entry->address - 1: entry->address;
			ht_up_update (map->addr_by_code_index, entry->code_index, (void *)addr);
		}
		dart_instruction_table_list_free (entries);
	}
	// The ObjectPool base, so a [PP, off] load can xref the pool slot at
	// pp_base + off. r2flutter_setup_pp_gp already resolved it into anal.gp.
	if (ctx->core) {
		map->pp_base = (ut64)r_config_get_i (ctx->core->config, "anal.gp");
		const char *arch = r_config_get (ctx->core->config, "asm.arch");
		const int bits = (int)r_config_get_i (ctx->core->config, "asm.bits");
		map->is_x64 = arch && bits == 64 && (!strcmp (arch, "x86") || !strcmp (arch, "x64"));
	}
	if (layout_ours) {
		dart_ctx_fini_layout (ctx, layout_owned);
	}
}

static const FlutterPpRef *flutter_pp_ref_map_get(FlutterPpRefMap *map, ut64 pp_off) {
	return map && map->by_pp_off? ht_up_find (map->by_pp_off, pp_off, NULL): NULL;
}

static ut64 flutter_pp_ref_code_addr(FlutterPpRefMap *map, ut64 code_index) {
	if (!map || !map->addr_by_code_index || code_index == UT64_MAX) {
		return 0;
	}
	bool found = false;
	ut64 addr = (ut64)ht_up_find (map->addr_by_code_index, code_index, &found);
	return found? addr: 0;
}

static void flutter_apply_model_to_core(FlutterAnalModel *model, RCore *core, FlutterAnalStats *stats) {
	if (!model || !core) {
		return;
	}
	RListIter *it;
	DartClassInfo *ci;
	r_list_foreach (model->classes, it, ci) {
		if (!ci || !R_STR_ISNOTEMPTY (ci->name)) {
			continue;
		}
		const DartStringInfo *csi = flutter_model_find_string_by_value (model, ci->name);
		if (csi && csi->address) {
			flutter_set_flag (core, "dart.class", ci->name, csi->address, 0, false);
			char *msg = r_str_newf ("dart: class %s", ci->name);
			flutter_append_comment (core, csi->address, msg, stats);
			free (msg);
		}
		if (R_STR_ISNOTEMPTY (ci->super_class_name)) {
			const DartStringInfo *ssi = flutter_model_find_string_by_value (model, ci->super_class_name);
			if (ssi && ssi->address) {
				flutter_set_flag (core, "dart.type", ci->super_class_name, ssi->address, 0, false);
			}
		}
		if (ci->fields) {
			RListIter *fit;
			DartFieldInfo *fi;
			r_list_foreach (ci->fields, fit, fi) {
				if (!fi || !R_STR_ISNOTEMPTY (fi->name)) {
					continue;
				}
				const DartStringInfo *fsi = flutter_model_find_string_by_value (model, fi->name);
				if (fsi && fsi->address) {
					char *field_name = r_str_newf ("%s.%s", ci->name, fi->name);
					flutter_set_flag (core, "dart.field", field_name, fsi->address, 0, true);
					char *msg = fi->type_name? r_str_newf ("dart: field %s offset=0x%x type=%s", field_name, fi->offset, fi->type_name): r_str_newf ("dart: field %s offset=0x%x", field_name, fi->offset);
					flutter_append_comment (core, fsi->address, msg, stats);
					free (msg);
					free (field_name);
				}
				if (R_STR_ISNOTEMPTY (fi->type_name)) {
					const DartStringInfo *tsi = flutter_model_find_string_by_value (model, fi->type_name);
					if (tsi && tsi->address) {
						flutter_set_flag (core, "dart.type", fi->type_name, tsi->address, 0, false);
					}
				}
			}
		}
		if (ci->methods) {
			RListIter *mit;
			DartMethodInfo *mi;
			r_list_foreach (ci->methods, mit, mi) {
				if (!mi || !mi->entry_point || !R_STR_ISNOTEMPTY (mi->name)) {
					continue;
				}
				ut64 addr = flutter_normalize_code_addr (mi->entry_point);
				char *flag_name = r_str_newf ("%s.%s", ci->name, mi->name);
				flutter_set_flag (core, "dart.method", flag_name, addr, 0, true);
				char *msg = r_str_newf ("dart: %s.%s", ci->name, mi->name);
				flutter_append_comment (core, addr, msg, stats);
				free (msg);
				free (flag_name);
			}
		}
	}
}

static void flutter_collect_entries_from_app(HtUP *seen, RVecFlutterEntry *entries, const DartApp *app) {
	if (!seen || !entries || !app || !app->functions) {
		return;
	}
	DartFunction *fn;
	R_VEC_FOREACH (app->functions, fn) {
		if (!fn->addr) {
			continue;
		}
		ut64 addr = flutter_normalize_code_addr (fn->addr);
		if (ht_up_find (seen, addr, NULL)) {
			continue;
		}
		RVecFlutterEntry_push_back (entries, &addr);
		ht_up_insert (seen, addr, entries);
	}
}

static bool flutter_collect_flag_entry_cb(RFlagItem *fi, void *user) {
	FlutterEntryCollector *collector = user;
	if (!collector || !fi || !flutter_flag_is_method (fi->name) || !fi->addr) {
		return true;
	}
	ut64 addr = flutter_normalize_code_addr (fi->addr);
	if (ht_up_find (collector->seen, addr, NULL)) {
		return true;
	}
	RVecFlutterEntry_push_back (collector->entries, &addr);
	ht_up_insert (collector->seen, addr, collector->entries);
	return true;
}

static void flutter_collect_entries_from_flags(HtUP *seen, RVecFlutterEntry *entries, RCore *core) {
	if (!seen || !entries || !core || !core->flags) {
		return;
	}
	FlutterEntryCollector collector = {
		.seen = seen,
		.entries = entries,
};
	r_flag_foreach_prefix (core->flags, "method.", -1, flutter_collect_flag_entry_cb, &collector);
	r_flag_foreach_prefix (core->flags, "dart.method.", -1, flutter_collect_flag_entry_cb, &collector);
}

static void flutter_apply_app_methods_to_core(RCore *core, const DartApp *app, FlutterAnalStats *stats) {
	if (!core || !app || !app->functions) {
		return;
	}
	DartFunction *fn;
	R_VEC_FOREACH (app->functions, fn) {
		if (!fn->addr || !R_STR_ISNOTEMPTY (fn->name)) {
			continue;
		}
		ut64 addr = flutter_normalize_code_addr (fn->addr);
		flutter_set_flag (core, "dart.method", flutter_method_leaf_name (fn->name), addr, fn->size, true);
		char *msg = r_str_newf ("dart: %s", fn->name);
		flutter_append_comment (core, addr, msg, stats);
		free (msg);
	}
}

static void flutter_collect_entries_from_model(HtUP *seen, RVecFlutterEntry *entries, FlutterAnalModel *model) {
	if (!seen || !entries || !model || !model->classes) {
		return;
	}
	RListIter *it;
	DartClassInfo *ci;
	r_list_foreach (model->classes, it, ci) {
		if (!ci || !ci->methods) {
			continue;
		}
		RListIter *mit;
		DartMethodInfo *mi;
		r_list_foreach (ci->methods, mit, mi) {
			if (!mi || !mi->entry_point) {
				continue;
			}
			ut64 addr = flutter_normalize_code_addr (mi->entry_point);
			if (ht_up_find (seen, addr, NULL)) {
				continue;
			}
			RVecFlutterEntry_push_back (entries, &addr);
			ht_up_insert (seen, addr, entries);
		}
	}
}

static RVecFlutterEntry *flutter_collect_entries(RCore *core, const DartApp *app, FlutterAnalModel *model) {
	RVecFlutterEntry *entries = RVecFlutterEntry_new ();
	HtUP *seen = ht_up_new0 ();
	flutter_collect_entries_from_flags (seen, entries, core);
	flutter_collect_entries_from_app (seen, entries, app);
	flutter_collect_entries_from_model (seen, entries, model);
	// Entries before first_entry_with_code still contain executable Dart code;
	// only their Code objects were discarded by the precompiler.
	if (model->it_entries) {
		DartInstructionTableEntry *entry;
		R_VEC_FOREACH (model->it_entries, entry) {
			if (entry->address && !ht_up_find (seen, entry->address, NULL)) {
				RVecFlutterEntry_push_back (entries, &entry->address);
				ht_up_insert (seen, entry->address, entries);
			}
		}
	}
	ht_up_free (seen);
	return entries;
}

static RAnalFunction *flutter_get_function_at_or_in(RAnal *anal, ut64 addr) {
	RAnalFunction *fcn = r_anal_get_function_at (anal, addr);
	if (fcn) {
		return fcn;
	}
	return r_anal_get_fcn_in (anal, addr, 0);
}

static void flutter_ensure_functions(RCore *core, RVecFlutterEntry *entries) {
	if (!core || !core->anal || !entries) {
		return;
	}
	RLogLevel old_level = r_log_get_level ();
	bool restore_log_level = old_level > R_LOG_LEVEL_INFO;
	if (restore_log_level) {
		r_log_set_level (R_LOG_LEVEL_INFO);
	}
	const bool prev_trycatch = dart_core_trycatch_suspend (core);
	// `af` only needs to recover each function's basic blocks here; the Dart
	// scan tracks its own args/fields and resolves calls from the snapshot, so
	// r2's variable analysis, call-following and jump-table recovery are pure
	// overhead - disabling them roughly halves this af storm, the dominant cost
	// of -AAA, without changing the recovered blocks.
	bool prev_calls = r_config_get_b (core->config, "anal.calls");
	bool prev_vars = r_config_get_b (core->config, "anal.vars");
	bool prev_jmptbl = r_config_get_b (core->config, "anal.jmp.tbl");
	r_config_set_b (core->config, "anal.calls", false);
	r_config_set_b (core->config, "anal.vars", false);
	r_config_set_b (core->config, "anal.jmp.tbl", false);
	ut64 *addrp;
	R_VEC_FOREACH (entries, addrp) {
		if (!*addrp) {
			continue;
		}
		if (!flutter_get_function_at_or_in (core->anal, *addrp)) {
			r_core_cmdf (core, "af @ 0x%" PFMT64x, *addrp);
		}
	}
	r_config_set_b (core->config, "anal.calls", prev_calls);
	r_config_set_b (core->config, "anal.vars", prev_vars);
	r_config_set_b (core->config, "anal.jmp.tbl", prev_jmptbl);
	dart_core_trycatch_restore (core, prev_trycatch);
	if (restore_log_level) {
		r_log_set_level (old_level);
	}
}

static void flutter_ensure_generic_string_flag(RCore *core, const DartStringInfo *si) {
	if (!core || !si || !si->address || R_STR_ISEMPTY (si->value)) {
		return;
	}
	flutter_set_flag (core, "dart.str", si->value, si->address, si->length, true);
}

static void flutter_annotate_string_ref(RCore *core, FlutterAnalModel *model, ut64 at, const DartStringInfo *si, FlutterAnalStats *stats) {
	if (!core || !si || !si->address) {
		return;
	}
	flutter_ensure_generic_string_flag (core, si);
	flutter_add_ref (core, at, si->address, R_ANAL_REF_TYPE_STRN | R_ANAL_REF_TYPE_READ);
	stats->string_refs++;
	char *msg = r_str_newf ("dart: string \"%s\"", si->value);
	flutter_append_comment (core, at, msg, stats);
	free (msg);
	if (flutter_model_find_class (model, si->value)) {
		stats->class_refs++;
		char *cmt = r_str_newf ("dart: class ref %s", si->value);
		flutter_append_comment (core, at, cmt, stats);
		free (cmt);
	}
}

static void flutter_annotate_field_ref(RCore *core, FlutterAnalModel *model, ut64 at, const DartClassInfo *ci, const DartFieldInfo *fi, bool is_write, FlutterAnalStats *stats) {
	if (!core || !ci || !fi) {
		return;
	}
	if (R_STR_ISNOTEMPTY (ci->name)) {
		const DartStringInfo *csi = flutter_model_find_string_by_value (model, ci->name);
		if (csi && csi->address) {
			flutter_add_ref (core, at, csi->address, R_ANAL_REF_TYPE_STRN | R_ANAL_REF_TYPE_READ);
			stats->class_refs++;
		}
	}
	if (R_STR_ISNOTEMPTY (fi->name)) {
		const DartStringInfo *fsi = flutter_model_find_string_by_value (model, fi->name);
		if (fsi && fsi->address) {
			flutter_add_ref (core, at, fsi->address, R_ANAL_REF_TYPE_STRN | (is_write? R_ANAL_REF_TYPE_WRITE: R_ANAL_REF_TYPE_READ));
			stats->field_refs++;
		}
	}
	if (R_STR_ISNOTEMPTY (fi->type_name)) {
		const DartStringInfo *tsi = flutter_model_find_string_by_value (model, fi->type_name);
		if (tsi && tsi->address) {
			flutter_add_ref (core, at, tsi->address, R_ANAL_REF_TYPE_STRN | R_ANAL_REF_TYPE_READ);
			stats->type_refs++;
		}
	}
	char *field_name = r_str_newf ("%s.%s", r_str_get (ci->name), r_str_get (fi->name));
	char *name = fi->type_name? r_str_newf (" : %s", fi->type_name): strdup ("");
	char *msg = r_str_newf ("dart: %s %s @ +0x%x%s", is_write? "write": "read", field_name, fi->offset, name);
	flutter_append_comment (core, at, msg, stats);
	free (msg);
	free (name);
	free (field_name);
}

static bool flutter_annotate_flag_ref(RCore *core, ut64 at, ut64 target, const char *name, FlutterAnalStats *stats) {
	const struct {
		const char *p;
		const char *l;
		ut64 *c;
	} t[] = {
		{ "dart.class.", "class ref", &stats->class_refs },
		{ "dart.type.", "type ref", &stats->type_refs },
		{ "dart.field.", "field ref", &stats->field_refs },
		{ "dart.str.", "string", &stats->string_refs },
		{ "str.", "string", &stats->string_refs },
};
	for (size_t i = 0; i < sizeof (t) / sizeof (t[0]); i++) {
		if (!r_str_startswith (name, t[i].p)) {
			continue;
		}
		flutter_add_ref (core, at, target, R_ANAL_REF_TYPE_STRN | R_ANAL_REF_TYPE_READ);
		(*t[i].c)++;
		char *msg = r_str_newf ("dart: "
			"%s %s",
			t[i].l,
			name + strlen (t[i].p));
		flutter_append_comment (core, at, msg, stats);
		free (msg);
		return true;
	}
	return false;
}

static void flutter_process_direct_ref(RCore *core, FlutterAnalModel *model, ut64 at, ut64 target, FlutterAnalStats *stats) {
	if (!core || !model || !at || !target) {
		return;
	}
	const DartStringInfo *si = flutter_model_find_string_by_addr (model, target);
	if (si) {
		flutter_annotate_string_ref (core, model, at, si, stats);
		return;
	}
	RFlagItem *fi = flutter_get_flag_at (core, target);
	if (fi) {
		flutter_annotate_flag_ref (core, at, target, fi->name, stats);
	}
}

static void flutter_process_call(RCore *core, FlutterAnalModel *model, ut64 at, ut64 target, FlutterAnalStats *stats) {
	if (!core || !at || !target) {
		return;
	}
	flutter_add_ref (core, at, target, R_ANAL_REF_TYPE_CALL);
	stats->call_xrefs++;
	const DartMethodInfo *mi = flutter_model_find_method (model, target);
	if (mi && R_STR_ISNOTEMPTY (mi->owner_name) && R_STR_ISNOTEMPTY (mi->name)) {
		char *msg = r_str_newf ("dart: "
			"call %s.%s",
			mi->owner_name,
			mi->name);
		flutter_append_comment (core, at, msg, stats);
		free (msg);
		return;
	}
	RFlagItem *fi = flutter_get_flag_at (core, target);
	if (fi && flutter_flag_is_method (fi->name)) {
		char *msg = r_str_newf ("dart: "
			"call %s",
			flutter_method_leaf_name (fi->name));
		flutter_append_comment (core, at, msg, stats);
		free (msg);
	}
}

static bool flutter_process_mov(FlutterAnalState *state, const FlutterOpInfo *info) {
	if (!state || !info || info->n_regs < 2) {
		return false;
	}
	int dst = flutter_reg_index (info->regs[0]);
	int src = flutter_reg_index (info->regs[1]);
	if (dst < 0 || src < 0) {
		return false;
	}
	state->regs[dst] = state->regs[src];
	return true;
}

static bool flutter_process_add(FlutterAnalState *state, const FlutterOpInfo *info) {
	if (!state || !info || info->n_regs < 2 || !info->has_imm) {
		return false;
	}
	int dst = flutter_reg_index (info->regs[0]);
	int src = flutter_reg_index (info->regs[1]);
	if (dst < 0 || src < 0) {
		return false;
	}
	if (flutter_reg_is_pp (info->regs[1])) {
		memset (&state->regs[dst], 0, sizeof (state->regs[dst]));
		state->regs[dst].has_pp_off = true;
		state->regs[dst].pp_off = info->imm;
		return true;
	}
	if (state->regs[src].has_pp_off) {
		state->regs[dst] = state->regs[src];
		state->regs[dst].pp_off += info->imm;
		return true;
	}
	memset (&state->regs[dst], 0, sizeof (state->regs[dst]));
	return true;
}

static bool flutter_process_stack_load(FlutterAnalState *state, const FlutterOpInfo *info) {
	if (!state || !info || info->n_regs < 1 || !info->has_mem || !flutter_reg_is_stack (info->mem_base)) {
		return false;
	}
	int dst = flutter_reg_index (info->regs[0]);
	if (dst < 0) {
		return false;
	}
	FlutterStackSlot *slot = flutter_state_get_stack_slot (state, info->mem_disp);
	if (slot) {
		state->regs[dst] = slot->value;
		return true;
	}
	memset (&state->regs[dst], 0, sizeof (state->regs[dst]));
	return true;
}

static bool flutter_process_stack_store(FlutterAnalState *state, const FlutterOpInfo *info) {
	if (!state || !info || info->n_regs < 1 || !info->has_mem || !flutter_reg_is_stack (info->mem_base)) {
		return false;
	}
	int src = flutter_reg_index (info->regs[0]);
	if (src < 0) {
		return false;
	}
	flutter_state_set_stack_slot (state, info->mem_disp, &state->regs[src]);
	return true;
}

// Annotate a non-string PP slot: name what the slot holds and, when it points
// at a code/data object we can locate, add a navigable xref to the target.
// Returns true when the slot resolved to a known entry.
static bool flutter_annotate_pp_ref(RCore *core, FlutterPpRefMap *pp_refs, ut64 at, ut64 pp_off, bool is_call, FlutterAnalStats *stats) {
	const FlutterPpRef *ref = flutter_pp_ref_map_get (pp_refs, pp_off);
	if (!ref) {
		return false;
	}
	ut64 target = flutter_pp_ref_code_addr (pp_refs, ref->code_index);
	const char *label = NULL;
	if (target) {
		RFlagItem *fi = r_flag_get_at (core->flags, target, false);
		label = (fi && R_STR_ISNOTEMPTY (fi->name))? fi->name: ref->name;
		flutter_add_ref (core, at, target, is_call? R_ANAL_REF_TYPE_CALL: (R_ANAL_REF_TYPE_DATA | R_ANAL_REF_TYPE_READ));
	} else if (ref->value_addr) {
		label = ref->name;
		flutter_add_ref (core, at, ref->value_addr, R_ANAL_REF_TYPE_DATA | R_ANAL_REF_TYPE_READ);
	} else {
		label = ref->name;
	}
	const char *what = is_call? "indirect call via PP+0x": "PP slot +0x";
	char *msg;
	if (R_STR_ISNOTEMPTY (label)) {
		char *escaped = r_str_escape_utf8 (label, false, true);
		msg = r_str_newf ("dart: %s%" PFMT64x " %s %s", what, pp_off, ref->kind, escaped);
		free (escaped);
	} else {
		msg = r_str_newf ("dart: %s%" PFMT64x " %s", what, pp_off, ref->kind);
	}
	flutter_append_comment (core, at, msg, stats);
	free (msg);
	return true;
}

static bool flutter_process_pp_load(RCore *core, FlutterAnalState *state, FlutterPpStringMap *pp_strings, FlutterPpRefMap *pp_refs, ut64 at, const FlutterOpInfo *info, FlutterAnalStats *stats) {
	if (!state || !info || info->n_regs < 1 || !info->has_mem) {
		return false;
	}
	int dst = flutter_reg_index (info->regs[0]);
	if (dst < 0) {
		return false;
	}
	ut64 pp_off = 0;
	if (flutter_reg_is_pp (info->mem_base)) {
		pp_off = (ut64)info->mem_disp;
	} else {
		int base = flutter_reg_index (info->mem_base);
		if (base < 0 || !state->regs[base].has_pp_off) {
			return false;
		}
		pp_off = state->regs[base].pp_off + (ut64)info->mem_disp;
	}
	// On x86-64 the heap tag is carried in r15, so the instruction offset is one
	// less than the collector/arm64 slot offset. Add it back to get the
	// canonical offset used for resolution maps and the slot address.
	const ut64 slot_off = pp_off + (pp_refs && pp_refs->is_x64? 1: 0);
	// The destination now holds the pool OBJECT at pp_off, not a PP pointer.
	// Marking it has_pp_off would make a later [dst, field] load look like a
	// bogus pool slot (e.g. a Code entry-point deref read as PP+off+7).
	memset (&state->regs[dst], 0, sizeof (state->regs[dst]));
	state->regs[dst].has_pp_slot = true;
	state->regs[dst].pp_slot = slot_off;
	// Link the instruction to the ObjectPool slot it reads (pp_base + off), so
	// `axt` on the slot shows the loading code; the slot's own ref to its value
	// (applied by -AA) then chains through to the string/object. Works on any
	// arch since pp_base + off is the slot address regardless of index scheme.
	if (pp_refs && pp_refs->pp_base) {
		flutter_add_ref (core, at, pp_refs->pp_base + slot_off, R_ANAL_REF_TYPE_DATA | R_ANAL_REF_TYPE_READ);
	}
	RList *strings = flutter_pp_string_map_get (pp_strings, slot_off);
	FlutterPpStringRef *first = strings? r_list_first (strings): NULL;
	if (!first || first->indirect) {
		if (!flutter_annotate_pp_ref (core, pp_refs, at, slot_off, false, stats)) {
			char *msg = r_str_newf ("dart: PP slot +0x%" PFMT64x, slot_off);
			flutter_append_comment (core, at, msg, stats);
			free (msg);
		}
	}
	RListIter *it;
	FlutterPpStringRef *string_ref;
	r_list_foreach (strings, it, string_ref) {
		flutter_set_flag (core, "dart.str", string_ref->string_value, string_ref->string_addr, (ut32)strlen (string_ref->string_value), true);
		flutter_add_ref (core, at, string_ref->string_addr, R_ANAL_REF_TYPE_STRN | R_ANAL_REF_TYPE_READ);
		stats->string_refs++;
		char *escaped = r_str_escape_utf8 (string_ref->string_value, false, true);
		char *msg = r_str_newf ("dart: PP slot +0x%" PFMT64x " %sstring \"%s\"", pp_off, string_ref->indirect? "contains ": "", escaped);
		flutter_append_comment (core, at, msg, stats);
		free (msg);
		free (escaped);
	}
	stats->pp_refs++;
	return true;
}

static bool flutter_process_field_load(RCore *core, FlutterAnalModel *model, FlutterAnalState *state, ut64 at, const FlutterOpInfo *info, FlutterAnalStats *stats) {
	if (!core || !model || !state || !info || info->n_regs < 1 || !info->has_mem) {
		return false;
	}
	int dst = flutter_reg_index (info->regs[0]);
	int base = flutter_reg_index (info->mem_base);
	if (dst < 0 || base < 0 || info->mem_disp < 0) {
		return false;
	}
	const DartClassInfo *ci = state->regs[base].klass;
	if (!ci) {
		return false;
	}
	const DartFieldInfo *fi = flutter_class_find_field (ci, (ut32)info->mem_disp);
	if (!fi) {
		memset (&state->regs[dst], 0, sizeof (state->regs[dst]));
		return false;
	}
	flutter_annotate_field_ref (core, model, at, ci, fi, false, stats);
	memset (&state->regs[dst], 0, sizeof (state->regs[dst]));
	state->regs[dst].field = fi;
	state->regs[dst].type_name = fi->type_name;
	if (R_STR_ISNOTEMPTY (fi->type_name)) {
		const DartClassInfo *field_class = flutter_model_find_class (model, fi->type_name);
		if (field_class) {
			state->regs[dst].klass = field_class;
		}
	}
	return true;
}

static bool flutter_process_field_store(RCore *core, FlutterAnalModel *model, FlutterAnalState *state, ut64 at, const FlutterOpInfo *info, FlutterAnalStats *stats) {
	if (!core || !model || !state || !info || info->n_regs < 1 || !info->has_mem) {
		return false;
	}
	int base = flutter_reg_index (info->mem_base);
	if (base < 0 || info->mem_disp < 0) {
		return false;
	}
	const DartClassInfo *ci = state->regs[base].klass;
	if (!ci) {
		return false;
	}
	const DartFieldInfo *fi = flutter_class_find_field (ci, (ut32)info->mem_disp);
	if (!fi) {
		return false;
	}
	flutter_annotate_field_ref (core, model, at, ci, fi, true, stats);
	return true;
}

// Keep the pool-slot taint across a dereference of a pool object, such as the
// `ldr xN, [xN, #entry_point]` that extracts a Code object's entry point right
// before an indirect call. Without this the slot association is lost.
static bool flutter_process_pp_slot_deref(FlutterAnalState *state, const FlutterOpInfo *info) {
	if (!state || !info || info->n_regs < 1 || !info->has_mem) {
		return false;
	}
	int base = flutter_reg_index (info->mem_base);
	if (base < 0 || !state->regs[base].has_pp_slot) {
		return false;
	}
	int dst = flutter_reg_index (info->regs[0]);
	if (dst < 0) {
		return false;
	}
	ut64 slot = state->regs[base].pp_slot;
	memset (&state->regs[dst], 0, sizeof (state->regs[dst]));
	state->regs[dst].has_pp_slot = true;
	state->regs[dst].pp_slot = slot;
	return true;
}

static void flutter_process_indirect_call(RCore *core, FlutterAnalState *state, FlutterPpRefMap *pp_refs, ut64 at, const FlutterOpInfo *info, FlutterAnalStats *stats) {
	if (!core || !state || !info || info->n_regs < 1) {
		return;
	}
	int reg = flutter_reg_index (info->regs[0]);
	if (reg < 0) {
		return;
	}
	// The call target is the object held in the register (a Code/Function
	// loaded from a PP slot), possibly after an entry-point deref. Use the slot
	// that value came from, not a PP-pointer offset.
	if (state->regs[reg].has_pp_slot) {
		ut64 slot = state->regs[reg].pp_slot;
		// A call through a resolved code slot gets a real CALL xref and the
		// target name; otherwise keep the plain via-PP note.
		if (!flutter_annotate_pp_ref (core, pp_refs, at, slot, true, stats)) {
			char *msg = r_str_newf ("dart: indirect call via PP+0x%" PFMT64x, slot);
			flutter_append_comment (core, at, msg, stats);
			free (msg);
		}
		stats->pp_refs++;
	}
}

static void flutter_scan_function(RCore *core, FlutterAnalModel *model, FlutterPpStringMap *pp_strings, FlutterPpRefMap *pp_refs, RAnalFunction *fcn, FlutterAnalStats *stats) {
	if (!core || !model || !fcn || !stats) {
		return;
	}
	FlutterAnalState state;
	flutter_state_init (&state);
	stats->functions++;

	const DartMethodInfo *mi = flutter_model_find_method (model, fcn->addr);
	if (mi && R_STR_ISNOTEMPTY (mi->owner_name)) {
		const DartClassInfo *owner = flutter_model_find_class (model, mi->owner_name);
		if (owner) {
			state.regs[0].klass = owner;
			state.regs[0].type_name = owner->name;
		}
	}

	HtUP *seen_ops = ht_up_new0 ();
	RAnalBlock *bb;
#if R2_ABIVERSION >= 168
	RAnalBlock **it;
	R_VEC_FOREACH (&fcn->bbs, it) {
		bb = *it;
#else
	RListIter *it;
	r_list_foreach (fcn->bbs, it, bb) {
#endif
		if (!bb || bb->size == 0) {
			continue;
		}
		for (ut64 at = bb->addr; at < bb->addr + bb->size;) {
			if (ht_up_find (seen_ops, at, NULL)) {
				at += 4;
				continue;
			}
			RAnalOp *op = r_core_anal_op (core, at, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_VAL | R_ARCH_OP_MASK_DISASM);
			if (!op || op->size <= 0) {
				r_anal_op_free (op);
				break;
			}
			ht_up_insert (seen_ops, at, (void *)true);

			FlutterOpInfo info;
			bool has_info = flutter_parse_opinfo (op, &info);
			if (op->ptr) {
				flutter_process_direct_ref (core, model, at, (ut64)op->ptr, stats);
			}
			if (op->val) {
				flutter_process_direct_ref (core, model, at, op->val, stats);
			}
			if (has_info && info.has_imm) {
				flutter_process_direct_ref (core, model, at, info.imm, stats);
			}
			if (has_info) {
				flutter_annotate_null_reg (core, at, op->type & R_ANAL_OP_TYPE_MASK, &info, stats);
			}

			// Use the effective type so x86-64 memory MOVs dispatch as LOAD/STORE.
			int etype = has_info? info.etype: (int)(op->type & R_ANAL_OP_TYPE_MASK);
			switch (etype) {
			case R_ANAL_OP_TYPE_MOV:
				if (!flutter_process_mov (&state, &info) && has_info && info.n_regs > 0) {
					int dst = flutter_reg_index (info.regs[0]);
					if (dst >= 0) {
						memset (&state.regs[dst], 0, sizeof (state.regs[dst]));
					}
				}
				break;
			case R_ANAL_OP_TYPE_ADD:
				(void)flutter_process_add (&state, &info);
				break;
			case R_ANAL_OP_TYPE_LOAD:
				if (!flutter_process_pp_load (core, &state, pp_strings, pp_refs, at, &info, stats) &&
					!flutter_process_stack_load (&state, &info) &&
					!flutter_process_field_load (core, model, &state, at, &info, stats) &&
					!flutter_process_pp_slot_deref (&state, &info) &&
					has_info && info.n_regs > 0) {
					int dst = flutter_reg_index (info.regs[0]);
					if (dst >= 0) {
						memset (&state.regs[dst], 0, sizeof (state.regs[dst]));
					}
				}
				break;
			case R_ANAL_OP_TYPE_STORE:
				(void)flutter_process_stack_store (&state, &info);
				(void)flutter_process_field_store (core, model, &state, at, &info, stats);
				break;
			case R_ANAL_OP_TYPE_CALL:
				if (op->jump) {
					flutter_process_call (core, model, at, op->jump, stats);
				}
				flutter_state_clobber_callers (&state);
				break;
			case R_ANAL_OP_TYPE_RCALL:
			case R_ANAL_OP_TYPE_UCALL:
			case R_ANAL_OP_TYPE_ICALL:
			case R_ANAL_OP_TYPE_IRCALL:
				if (has_info) {
					flutter_process_indirect_call (core, &state, pp_refs, at, &info, stats);
				}
				flutter_state_clobber_callers (&state);
				break;
			default:
				break;
			}
			at += op->size;
			r_anal_op_free (op);
		}
	}
	ht_up_free (seen_ops);
	flutter_state_fini (&state);
}

static void flutter_scan_functions(RCore *core, FlutterAnalModel *model, FlutterPpStringMap *pp_strings, FlutterPpRefMap *pp_refs, RVecFlutterEntry *entries, FlutterAnalStats *stats) {
	if (!core || !model || !entries || !stats) {
		return;
	}
	HtUP *seen_fcns = ht_up_new0 ();
	ut64 *addrp;
	R_VEC_FOREACH (entries, addrp) {
		if (!*addrp) {
			continue;
		}
		RAnalFunction *fcn = flutter_get_function_at_or_in (core->anal, *addrp);
		if (!fcn || ht_up_find (seen_fcns, fcn->addr, NULL)) {
			continue;
		}
		ht_up_insert (seen_fcns, fcn->addr, fcn);
		flutter_scan_function (core, model, pp_strings, pp_refs, fcn, stats);
	}
	ht_up_free (seen_fcns);
}

// Expose the reconstructed ObjectPool as r2's global pointer so that plain-r2
// analysis and ESIL resolve `[x27, off]` loads to pool addresses, matching how
// `r2flutter -p -r` already wires it up. x27 (PP) is the only Dart reserved
// register with a static address; x22 (NULL_REG) and x26 (THR) are runtime
// pointers and cannot be seeded this way.
void r2flutter_setup_pp_gp(RCore *core, DartCtx *dctx) {
	if (!core || !dctx) {
		return;
	}
	// Resolve on a shallow copy: dart_resolve_pp_info populates the read cache
	// (ctx->rmem) and can leave a stale layout pointer in the context. The real
	// dctx is copied by value into the analysis DartApp, so polluting it here
	// would double-free that cache. The copy shares heap-owned pointers with
	// dctx, so we only release what we allocated into it (its own rmem).
	DartCtx probe = *dctx;
	probe.rmem = NULL;
	probe.layout = NULL;
	// Dart's PP register is x27 on arm64 and r15 on x86-64.
	const char *arch = r_config_get (core->config, "asm.arch");
	const int bits = (int)r_config_get_i (core->config, "asm.bits");
	const bool is_x64 = arch && bits == 64 && (!strcmp (arch, "x86") || !strcmp (arch, "x64"));
	const char *pp_reg = is_x64? "r15": "x27";
	DartPpInfo pp = { 0 };
	if (dart_resolve_pp_info (&probe, &pp) && pp.base) {
		char roregs[32];
		snprintf (roregs, sizeof (roregs), "%s,gp,zero", pp_reg);
		r_config_set_i (core->config, "anal.gp", pp.base);
		r_config_set (core->config, "anal.gpseed", pp_reg);
		r_config_set (core->config, "anal.roregs", roregs);
		r_flag_set (core->flags, "PP", pp.base, 1);
	}
	dart_pp_info_fini (&pp);
	dart_read_cache_free (probe.rmem);
}

// Apply the recovered ObjectPool xref graph (including data-image references
// such as a const object pointing at a string) so `axt` resolves pool strings
// that no instruction loads directly. Runs on a clean copy of the context:
// extraction needs the pristine state the standalone `-x` command sees, and the
// copy shares heap-owned pointers so only its own read cache is freed. Cheap
// relative to the function scan, which is why -AA can afford it. Returns the
// number of xrefs applied.
int r2flutter_apply_pool_xrefs(RCore *core, DartCtx *dctx) {
	if (!core || !dctx) {
		return 0;
	}
	DartCtx xrctx = *dctx;
	xrctx.core = core;
	xrctx.rmem = NULL;
	xrctx.layout = NULL;
	xrctx.dump_string_refs = true;
	int applied = dart_pool_apply_xrefs (&xrctx);
	dart_read_cache_free (xrctx.rmem);
	return applied;
}

bool r2flutter_analysis_run(RCore *core, DartCtx *dctx, bool quiet) {
	R_RETURN_VAL_IF_FAIL (core && dctx, false);
	DartApp *app = dart_app_new_from_core (core, dctx);
	if (!app) {
		R_LOG_ERROR ("r2flutter: failed to create DartApp");
		return false;
	}
	dart_app_load_info (app);
	dart_dumper_apply_to_core (app, true);

	FlutterAnalModel model;
	if (!flutter_model_load (&model, core, &app->dctx)) {
		dart_app_free (app);
		R_LOG_ERROR ("r2flutter: failed to load metadata for analysis");
		return false;
	}

	FlutterAnalStats stats = { 0 };
	flutter_apply_app_methods_to_core (core, app, &stats);
	flutter_apply_model_to_core (&model, core, &stats);

	FlutterPpStringMap pp_strings;
	flutter_pp_string_map_init (&pp_strings);
	flutter_pp_string_map_load (&app->dctx, NULL, &pp_strings);

	FlutterPpRefMap pp_refs;
	flutter_pp_ref_map_init (&pp_refs);
	flutter_pp_ref_map_load (&app->dctx, &pp_refs);

	RVecFlutterEntry *entries = flutter_collect_entries (core, app, &model);
	flutter_ensure_functions (core, entries);
	dart_dumper_name_functions (app);
	flutter_scan_functions (core, &model, &pp_strings, &pp_refs, entries, &stats);

	int graph_xrefs = r2flutter_apply_pool_xrefs (core, dctx);

	if (!quiet) {
		R_LOG_INFO ("Flutter analysis: %d functions, %d calls, %d fields, %d classes, %d types, %d strings, %d PP refs, %d graph xrefs",
			(int)stats.functions,
			(int)stats.call_xrefs,
			(int)stats.field_refs,
			(int)stats.class_refs,
			(int)stats.type_refs,
			(int)stats.string_refs,
			(int)stats.pp_refs,
			graph_xrefs);
	}

	RVecFlutterEntry_free (entries);
	flutter_pp_string_map_fini (&pp_strings);
	flutter_pp_ref_map_fini (&pp_refs);
	flutter_model_fini (&model);
	dart_app_free (app);
	return true;
}
