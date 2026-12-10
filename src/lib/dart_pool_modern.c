/* r2flutter - MIT - Copyright 2026 - pancake */

#include "dart_pool_parse_priv.h"

typedef enum {
	MODERN_ALLOC_SIMPLE,
	MODERN_ALLOC_CANONICAL_SET,
	MODERN_ALLOC_STRING,
	MODERN_ALLOC_MINT,
	MODERN_ALLOC_ARRAY,
	MODERN_ALLOC_WEAK_ARRAY,
	MODERN_ALLOC_TYPE_ARGUMENTS,
	MODERN_ALLOC_CLASS,
	MODERN_ALLOC_CODE,
	MODERN_ALLOC_OBJECT_POOL,
	MODERN_ALLOC_RODATA,
	MODERN_ALLOC_EXCEPTION_HANDLERS,
	MODERN_ALLOC_CONTEXT,
	MODERN_ALLOC_CONTEXT_SCOPE,
	MODERN_ALLOC_RECORD,
	MODERN_ALLOC_TYPED_DATA,
	MODERN_ALLOC_VARIABLE,
	MODERN_ALLOC_INSTANCE,
	MODERN_ALLOC_EMPTY,
	MODERN_ALLOC_UNKNOWN,
} ModernAllocKind;

typedef enum {
	MODERN_FILL_NONE,
	MODERN_FILL_REFS,
	MODERN_FILL_CLASS,
	MODERN_FILL_ARRAY,
	MODERN_FILL_WEAK_ARRAY,
	MODERN_FILL_TYPE_ARGUMENTS,
	MODERN_FILL_EXCEPTION_HANDLERS,
	MODERN_FILL_CONTEXT,
	MODERN_FILL_CONTEXT_SCOPE,
	MODERN_FILL_CODE,
	MODERN_FILL_OBJECT_POOL,
	MODERN_FILL_INLINE_BYTES,
	MODERN_FILL_TYPED_DATA,
	MODERN_FILL_RECORD,
	MODERN_FILL_CLOSURE,
	MODERN_FILL_LOCAL_VAR_DESCRIPTORS,
	MODERN_FILL_INSTANCE,
	MODERN_FILL_UNKNOWN,
} ModernFillKind;

typedef enum {
	MODERN_SCALAR_UNSIGNED,
	MODERN_SCALAR_TAGGED32,
	MODERN_SCALAR_TAGGED64,
	MODERN_SCALAR_BOOL,
	MODERN_SCALAR_INT8,
	MODERN_SCALAR_UINT8,
	MODERN_SCALAR_RAW32,
	MODERN_SCALAR_REFID,
} ModernScalarOp;

typedef struct {
	ModernFillKind kind;
	int num_refs;
	int name_idx;
	int owner_idx;
	int scalar_count;
	ModernScalarOp scalars[6];
} ModernFillSpec;

typedef struct {
	DartCidKind cid_kind;
	ModernFillKind kind;
	int num_refs;
	int name_idx;
	int owner_idx;
	int scalar_count;
	ModernScalarOp scalars[4];
} ModernFillSpecRule;

typedef struct {
	int cid;
	bool is_canonical;
	bool is_immutable;
	ut64 count;
	ut64 start_ref;
	ut64 main_count;
	ModernAllocKind alloc_kind;
	ModernFillKind fill_kind;
	ut64 tag_offset;
	ut64 alloc_offset;
	ut64 alloc_end;
	ut64 fill_offset;
	ut64 fill_end;
	ut64 alloc_items_total;
	ut64 alloc_items_first;
	ut64 alloc_items_min;
	ut64 alloc_items_max;
	ut64 alloc_items_count;
	ut64 discarded_count;
	bool fill_parsed;
	bool fill_ok;
	int next_field_offset_words;
	ut8 *discarded_codes;
	ut64 *alloc_items;
} ModernClusterMeta;

typedef struct {
	DartCtx *ctx;
	const ModernClusterMeta *meta;
	ut64 num_clusters;
	ut64 refs_count;
	ut64 num_base_objects;
	const ModernClusterMeta **cluster_by_ref;
	char **strings_by_ref;
	ut64 *string_addr_by_ref;
	ut32 *string_flags_by_ref;
	ut64 *class_name_ref;
	ut32 *class_id_by_ref;
	ut64 *library_name_ref;
	ut64 *patch_wrapped_ref;
	ut64 *function_name_ref;
	ut64 *function_owner_ref;
	ut64 *function_code_index;
	ut64 *field_name_ref;
	ut64 *field_owner_ref;
} ModernRefResolver;

typedef struct {
	char **strings_by_ref;
	ut64 *string_addr_by_ref;
	ut64 refs_count;
} ModernDirectStringResolver;

typedef struct {
	char **strings_by_ref;
	const ut64 *class_name_ref;
	const ut64 *library_name_ref;
	const ut64 *patch_wrapped_ref;
	const ut64 *function_name_ref;
	ut64 refs_count;
} ModernRefNameMap;

typedef struct {
	const char *kind;
	char *name;
	int cid;
	ut64 code_index;
} ModernResolvedRef;

typedef struct {
	ut64 index;
	ut64 stream_offset;
	ut64 value_offset;
	ut64 ref;
	ut64 raw;
	ut8 bits;
	ut8 type;
	ut8 patch;
	ut8 behavior;
	ModernResolvedRef resolved;
} ModernPoolEntry;

typedef struct {
	DartCtx *ctx;
	const ModernClusterMeta *all_meta;
	RStrBuf *sb;
	PJ *pj;
	const char *r2_scope;
	ut64 num_clusters;
	ut64 num_base_objects;
	ut64 cluster_index;
	ut64 pool_index;
	ut64 pool_ref;
	ut64 pp_base;
	int limit;
	int detail;
} ModernEmitCtx;

typedef struct {
	DartCtx *ctx;
	RList *classes;
	DartClassInfo **class_by_ref;
	int64_t *mint_values;
	ut8 *mint_ok;
	ut64 refs_count;
} ModernClassExtractCtx;

typedef struct {
	ModernClassExtractCtx *extract;
	char **strings_by_ref;
	ut64 refs_count;
	RList *methods;
	ut64 *library_url_ref; // library ref -> its url string ref
	ut64 *patch_wrapped_ref; // patch class ref -> the class it patches
} ModernClassWalk;

typedef struct {
	const char *op;
	const char *name;
} ModernOpNameMap;

static const ModernOpNameMap modern_op_name_map[] = {
	{ "==", "eq" },
	{ "<", "lt" },
	{ ">", "gt" },
	{ "<=", "lte" },
	{ ">=", "gte" },
	{ "=", "assign" },
	{ "[]", "at" },
	{ "[]=", "at_assign" },
	{ "++", "increment" },
	{ "--", "decrement" },
	{ "+", "add" },
	{ "-", "sub" },
	{ "*", "mul" },
	{ "~/", "div" },
	{ "/", "divf" },
	{ "%", "mod" },
	{ "&", "LAnd" },
	{ "|", "LOr" },
	{ "^", "xor" },
	{ "~", "not" },
	{ ">>", "shr" },
	{ "<<", "shal" },
	{ ">>>", "ushr" },
	{ NULL, NULL }
};

bool modern_supported(DartCtx *ctx) {
	if (!ctx || !ctx->layout || (ctx->compressed_word_size != 4 && ctx->compressed_word_size != 8)) {
		return false;
	}
	return ctx->layout->tag_style == DART_TAG_STYLE_OBJECT_HEADER ||
		ctx->layout->tag_style == DART_TAG_STYLE_CID_SHIFT1;
}

static const char *modern_alloc_kind_name(ModernAllocKind kind) {
	switch (kind) {
	case MODERN_ALLOC_SIMPLE:
		return "simple";
	case MODERN_ALLOC_CANONICAL_SET:
		return "canonical_set";
	case MODERN_ALLOC_STRING:
		return "string";
	case MODERN_ALLOC_MINT:
		return "mint";
	case MODERN_ALLOC_ARRAY:
		return "array";
	case MODERN_ALLOC_WEAK_ARRAY:
		return "weak_array";
	case MODERN_ALLOC_TYPE_ARGUMENTS:
		return "type_arguments";
	case MODERN_ALLOC_CLASS:
		return "class";
	case MODERN_ALLOC_CODE:
		return "code";
	case MODERN_ALLOC_OBJECT_POOL:
		return "object_pool";
	case MODERN_ALLOC_RODATA:
		return "rodata";
	case MODERN_ALLOC_EXCEPTION_HANDLERS:
		return "exception_handlers";
	case MODERN_ALLOC_CONTEXT:
		return "context";
	case MODERN_ALLOC_CONTEXT_SCOPE:
		return "context_scope";
	case MODERN_ALLOC_RECORD:
		return "record";
	case MODERN_ALLOC_TYPED_DATA:
		return "typed_data";
	case MODERN_ALLOC_VARIABLE:
		return "variable";
	case MODERN_ALLOC_INSTANCE:
		return "instance";
	case MODERN_ALLOC_EMPTY:
		return "empty";
	case MODERN_ALLOC_UNKNOWN:
	default:
		return "unknown";
	}
}

static const char *modern_fill_kind_name(ModernFillKind kind) {
	switch (kind) {
	case MODERN_FILL_NONE:
		return "none";
	case MODERN_FILL_REFS:
		return "refs";
	case MODERN_FILL_CLASS:
		return "class";
	case MODERN_FILL_ARRAY:
		return "array";
	case MODERN_FILL_WEAK_ARRAY:
		return "weak_array";
	case MODERN_FILL_TYPE_ARGUMENTS:
		return "type_arguments";
	case MODERN_FILL_EXCEPTION_HANDLERS:
		return "exception_handlers";
	case MODERN_FILL_CONTEXT:
		return "context";
	case MODERN_FILL_CONTEXT_SCOPE:
		return "context_scope";
	case MODERN_FILL_CODE:
		return "code";
	case MODERN_FILL_OBJECT_POOL:
		return "object_pool";
	case MODERN_FILL_INLINE_BYTES:
		return "inline_bytes";
	case MODERN_FILL_TYPED_DATA:
		return "typed_data";
	case MODERN_FILL_RECORD:
		return "record";
	case MODERN_FILL_CLOSURE:
		return "closure";
	case MODERN_FILL_LOCAL_VAR_DESCRIPTORS:
		return "local_var_descriptors";
	case MODERN_FILL_INSTANCE:
		return "instance";
	case MODERN_FILL_UNKNOWN:
	default:
		return "unknown";
	}
}

static void modern_cluster_record_item(ModernClusterMeta *meta, ut64 item) {
	if (!meta->alloc_items_count) {
		meta->alloc_items_first = item;
		meta->alloc_items_min = item;
		meta->alloc_items_max = item;
	} else {
		meta->alloc_items_min = R_MIN (meta->alloc_items_min, item);
		meta->alloc_items_max = R_MAX (meta->alloc_items_max, item);
	}
	meta->alloc_items_total += item;
	meta->alloc_items_count++;
}

typedef struct {
	int native_pointer;
	int class_;
	int patch_class;
	int function;
	int closure_data;
	int field;
	int library;
	int weak_array;
	int weak_serialization_reference;
	int code;
	int object_pool;
	int string;
	int one_byte_string;
	int two_byte_string;
	int array;
	int immutable_array;
	int growable_array;
	int mint;
	int double_;
	int type_arguments;
	int type;
	int function_type;
	int record_type;
	int type_parameter;
	int local_var_descriptors;
	int exception_handlers;
	int context;
	int context_scope;
	int record;
	int typed_data;
	int external_typed_data;
	int typed_data_view;
	int instance;
	int library_prefix;
	int closure;
	int float32x4;
	int int32x4;
	int float64x2;
	int capability;
	int receive_port;
	int send_port;
	int stack_trace;
	int suspend_state;
	int regexp;
	int weak_property;
	int weak_reference;
	int future_or;
	int user_tag;
	int transferable_typed_data;
	int map;
	int const_map;
	int set;
	int const_set;
	int num_predefined_cids;
	int typed_data_internal_base;
	int typed_data_internal_limit;
	int typed_data_stride;
	// Pre-3.0 snapshots (Dart 2.x) use an older serialization format for a
	// handful of clusters. Their readers are gated on this flag; everything
	// else is shared.
	bool legacy_format;
	bool legacy_type_combined_byte;
	bool shift1_format;
	bool closure_variable;
	// every CID this layout defines, indexed by kind; -1 when the kind is absent
	int by_kind[DART_CID_KIND_COUNT];
} ModernCidCache;

// True for Dart 2.x snapshots, whose serializer predates the format changes
// that landed with Dart 3.0 (object pool entry snapshot-behavior bits, extra
// fields in several clusters, the 1<<20 top-level class-id base, etc.).
static bool modern_layout_is_legacy(const DartVerLayout *layout) {
	if (!layout || !layout->dart_version) {
		return false;
	}
	return dart_version_compare (layout->dart_version, "3.0.0") < 0;
}

static ModernCidCache modern_cid_cache_init(const DartVerLayout *layout) {
	ModernCidCache cids = {
		.native_pointer = dart_cid_get (layout, DART_CID_NATIVE_POINTER),
		.class_ = dart_cid_get (layout, DART_CID_CLASS),
		.patch_class = dart_cid_get (layout, DART_CID_PATCH_CLASS),
		.function = dart_cid_get (layout, DART_CID_FUNCTION),
		.closure_data = dart_cid_get (layout, DART_CID_CLOSURE_DATA),
		.field = dart_cid_get (layout, DART_CID_FIELD),
		.library = dart_cid_get (layout, DART_CID_LIBRARY),
		.weak_array = dart_cid_get (layout, DART_CID_WEAK_ARRAY),
		.weak_serialization_reference = dart_cid_get (layout, DART_CID_WEAK_SERIALIZATION_REFERENCE),
		.code = dart_cid_get (layout, DART_CID_CODE),
		.object_pool = dart_cid_get (layout, DART_CID_OBJECT_POOL),
		.string = dart_cid_get (layout, DART_CID_STRING),
		.one_byte_string = dart_cid_get (layout, DART_CID_ONE_BYTE_STRING),
		.two_byte_string = dart_cid_get (layout, DART_CID_TWO_BYTE_STRING),
		.array = dart_cid_get (layout, DART_CID_ARRAY),
		.immutable_array = dart_cid_get (layout, DART_CID_IMMUTABLE_ARRAY),
		.growable_array = dart_cid_get (layout, DART_CID_GROWABLE_OBJECT_ARRAY),
		.mint = dart_cid_get (layout, DART_CID_MINT),
		.double_ = dart_cid_get (layout, DART_CID_DOUBLE),
		.type_arguments = dart_cid_get (layout, DART_CID_TYPE_ARGUMENTS),
		.type = dart_cid_get (layout, DART_CID_TYPE),
		.function_type = dart_cid_get (layout, DART_CID_FUNCTION_TYPE),
		.record_type = dart_cid_get (layout, DART_CID_RECORD_TYPE),
		.type_parameter = dart_cid_get (layout, DART_CID_TYPE_PARAMETER),
		.local_var_descriptors = dart_cid_get (layout, DART_CID_LOCAL_VAR_DESCRIPTORS),
		.exception_handlers = dart_cid_get (layout, DART_CID_EXCEPTION_HANDLERS),
		.context = dart_cid_get (layout, DART_CID_CONTEXT),
		.context_scope = dart_cid_get (layout, DART_CID_CONTEXT_SCOPE),
		.record = dart_cid_get (layout, DART_CID_RECORD),
		.typed_data = dart_cid_get (layout, DART_CID_TYPED_DATA),
		.external_typed_data = dart_cid_get (layout, DART_CID_EXTERNAL_TYPED_DATA),
		.typed_data_view = dart_cid_get (layout, DART_CID_TYPED_DATA_VIEW),
		.instance = dart_cid_get (layout, DART_CID_INSTANCE),
		.library_prefix = dart_cid_get (layout, DART_CID_LIBRARY_PREFIX),
		.closure = dart_cid_get (layout, DART_CID_CLOSURE),
		.float32x4 = dart_cid_get (layout, DART_CID_FLOAT32X4),
		.int32x4 = dart_cid_get (layout, DART_CID_INT32X4),
		.float64x2 = dart_cid_get (layout, DART_CID_FLOAT64X2),
		.capability = dart_cid_get (layout, DART_CID_CAPABILITY),
		.receive_port = dart_cid_get (layout, DART_CID_RECEIVE_PORT),
		.send_port = dart_cid_get (layout, DART_CID_SEND_PORT),
		.stack_trace = dart_cid_get (layout, DART_CID_STACK_TRACE),
		.suspend_state = dart_cid_get (layout, DART_CID_SUSPEND_STATE),
		.regexp = dart_cid_get (layout, DART_CID_REGEXP),
		.weak_property = dart_cid_get (layout, DART_CID_WEAK_PROPERTY),
		.weak_reference = dart_cid_get (layout, DART_CID_WEAK_REFERENCE),
		.future_or = dart_cid_get (layout, DART_CID_FUTURE_OR),
		.user_tag = dart_cid_get (layout, DART_CID_USER_TAG),
		.transferable_typed_data = dart_cid_get (layout, DART_CID_TRANSFERABLE_TYPED_DATA),
		.map = dart_cid_get (layout, DART_CID_MAP),
		.const_map = dart_cid_get (layout, DART_CID_CONST_MAP),
		.set = dart_cid_get (layout, DART_CID_SET),
		.const_set = dart_cid_get (layout, DART_CID_CONST_SET),
		.num_predefined_cids = dart_cid_get (layout, DART_CID_NUM_PREDEFINED_CIDS),
		.typed_data_internal_base = dart_cid_typed_data_base (layout),
		.typed_data_internal_limit = dart_cid_typed_data_limit (layout),
		.typed_data_stride = dart_cid_typed_data_stride (layout),
		.legacy_format = modern_layout_is_legacy (layout),
		.legacy_type_combined_byte = layout && dart_version_compare (layout->dart_version, "2.19.0") == -1,
		.shift1_format = layout && layout->tag_style == DART_TAG_STYLE_CID_SHIFT1,
		.closure_variable = layout && layout->closure_variable,
};
	for (int kind = 0; kind < DART_CID_KIND_COUNT; kind++) {
		cids.by_kind[kind] = dart_cid_get (layout, (DartCidKind)kind);
	}
	return cids;
}

static inline int modern_cid_of_kind(const ModernCidCache *cids, DartCidKind kind) {
	return (kind > DART_CID_ILLEGAL && kind < DART_CID_KIND_COUNT)? cids->by_kind[kind]: -1;
}

static inline bool modern_cid_eq(int cid, int value) {
	return value >= 0 && cid == value;
}

static inline bool modern_is_string_cid(const ModernCidCache *cids, int cid) {
	return modern_cid_eq (cid, cids->string) || modern_cid_eq (cid, cids->one_byte_string) || modern_cid_eq (cid, cids->two_byte_string);
}

static inline bool modern_is_array_cid(const ModernCidCache *cids, int cid) {
	return modern_cid_eq (cid, cids->array) || modern_cid_eq (cid, cids->immutable_array);
}

static bool modern_typed_data_internal_kind(const ModernCidCache *cids, int cid, int *out_rem) {
	if (cids->typed_data_stride <= 0 || cid < cids->typed_data_internal_base || cid >= cids->typed_data_internal_limit) {
		return false;
	}
	const int rem = (cid - cids->typed_data_internal_base) % cids->typed_data_stride;
	if (out_rem) {
		*out_rem = rem;
	}
	return true;
}

static bool modern_is_typed_data_alloc_cid(const ModernCidCache *cids, int cid) {
	if (modern_cid_eq (cid, cids->native_pointer) || modern_cid_eq (cid, cids->typed_data)) {
		return true;
	}
	int rem;
	return modern_typed_data_internal_kind (cids, cid, &rem) && !rem;
}

static bool modern_is_rodata_cid(const ModernCidCache *cids, int cid) {
	const int pc_descriptors = cids->object_pool + 1;
	return pc_descriptors > 0 && cid >= pc_descriptors && cid <= pc_descriptors + 2;
}

static int modern_typed_data_element_size(const ModernCidCache *cids, int cid) {
	if (modern_cid_eq (cid, cids->native_pointer) || modern_cid_eq (cid, cids->typed_data)) {
		return 1;
	}
	if (cid < cids->typed_data_internal_base || cid >= cids->typed_data_internal_limit || cids->typed_data_stride <= 0) {
		return 1;
	}
	const int idx = (cid - cids->typed_data_internal_base) / cids->typed_data_stride;
	static const int sizes[] = { 1, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 16, 16, 16 };
	if (idx >= 0 && idx < (int) (sizeof (sizes) / sizeof (sizes[0]))) {
		return sizes[idx];
	}
	return 1;
}

static bool modern_is_simple_alloc_cid(const ModernCidCache *cids, int cid) {
	return modern_cid_eq (cid, cids->library_prefix) ||
		modern_cid_eq (cid, cids->closure) ||
		modern_cid_eq (cid, cids->double_) ||
		modern_cid_eq (cid, cids->float32x4) ||
		modern_cid_eq (cid, cids->int32x4) ||
		modern_cid_eq (cid, cids->float64x2) ||
		modern_cid_eq (cid, cids->capability) ||
		modern_cid_eq (cid, cids->receive_port) ||
		modern_cid_eq (cid, cids->send_port) ||
		modern_cid_eq (cid, cids->stack_trace) ||
		modern_cid_eq (cid, cids->suspend_state) ||
		modern_cid_eq (cid, cids->regexp) ||
		modern_cid_eq (cid, cids->weak_property) ||
		modern_cid_eq (cid, cids->weak_reference) ||
		modern_cid_eq (cid, cids->future_or) ||
		modern_cid_eq (cid, cids->user_tag) ||
		modern_cid_eq (cid, cids->transferable_typed_data) ||
		modern_cid_eq (cid, cids->map) ||
		modern_cid_eq (cid, cids->const_map) ||
		modern_cid_eq (cid, cids->set) ||
		modern_cid_eq (cid, cids->const_set) ||
		modern_cid_eq (cid, cids->growable_array);
}

bool modern_skip_n_bytes(ClusterStream *s, ut64 len) {
	if (!s || s->cursor + len > s->end) {
		return false;
	}
	s->cursor += len;
	return true;
}

static bool modern_skip_scalar(ClusterStream *s, ModernScalarOp op) {
	ut64 uv = 0;
	ut32 u32v = 0;
	int64_t i64v = 0;
	switch (op) {
	case MODERN_SCALAR_UNSIGNED:
		return cs_read_unsigned (s, &uv);
	case MODERN_SCALAR_TAGGED32:
		return cs_read_tagged32 (s, &u32v);
	case MODERN_SCALAR_TAGGED64:
		return cs_read_tagged64 (s, &i64v);
	case MODERN_SCALAR_BOOL:
	case MODERN_SCALAR_INT8:
	case MODERN_SCALAR_UINT8:
		return modern_skip_n_bytes (s, 1);
	case MODERN_SCALAR_RAW32:
		return modern_skip_n_bytes (s, 4);
	case MODERN_SCALAR_REFID:
		return cs_read_ref_id (s, &uv);
	default:
		return false;
	}
}

static bool modern_skip_canonical_set(ClusterStream *s, ut64 count) {
	ut64 table_len = 0;
	ut64 first_element = 0;
	if (!cs_read_unsigned (s, &table_len)) {
		return false;
	}
	if (!cs_read_unsigned (s, &first_element)) {
		return false;
	}
	if (first_element > count) {
		return false;
	}
	for (ut64 i = first_element; i < count; i++) {
		ut64 gap = 0;
		if (!cs_read_unsigned (s, &gap)) {
			return false;
		}
	}
	return true;
}

static ModernAllocKind modern_alloc_kind(const ModernCidCache *cids, int compressed_word_size, int cid) {
	if (modern_is_string_cid (cids, cid)) {
		return compressed_word_size == 8? MODERN_ALLOC_RODATA: MODERN_ALLOC_STRING;
	}
	if (modern_cid_eq (cid, cids->mint)) {
		return MODERN_ALLOC_MINT;
	}
	if (modern_cid_eq (cid, cids->double_)) {
		return MODERN_ALLOC_SIMPLE;
	}
	if (cids->closure_variable && modern_cid_eq (cid, cids->closure)) {
		return MODERN_ALLOC_VARIABLE;
	}
	// Dart 3.13 base objects such as empty_var_descriptors are serialized in
	// early clusters; LocalVarDescriptors::ReadAlloc stores a count followed by
	// the entry count of each object.
	if (modern_cid_eq (cid, cids->local_var_descriptors)) {
		return MODERN_ALLOC_VARIABLE;
	}
	if (modern_is_simple_alloc_cid (cids, cid)) {
		return MODERN_ALLOC_SIMPLE;
	}
	if (modern_is_array_cid (cids, cid)) {
		return MODERN_ALLOC_ARRAY;
	}
	if (modern_cid_eq (cid, cids->weak_array)) {
		return MODERN_ALLOC_WEAK_ARRAY;
	}
	if (modern_cid_eq (cid, cids->type_arguments)) {
		return MODERN_ALLOC_TYPE_ARGUMENTS;
	}
	if (modern_cid_eq (cid, cids->class_)) {
		return MODERN_ALLOC_CLASS;
	}
	if (modern_cid_eq (cid, cids->code)) {
		return MODERN_ALLOC_CODE;
	}
	if (modern_cid_eq (cid, cids->object_pool)) {
		return MODERN_ALLOC_OBJECT_POOL;
	}
	if (modern_is_rodata_cid (cids, cid)) {
		return MODERN_ALLOC_RODATA;
	}
	if (modern_cid_eq (cid, cids->exception_handlers)) {
		return MODERN_ALLOC_EXCEPTION_HANDLERS;
	}
	if (modern_cid_eq (cid, cids->context)) {
		return MODERN_ALLOC_CONTEXT;
	}
	if (modern_cid_eq (cid, cids->context_scope)) {
		return MODERN_ALLOC_CONTEXT_SCOPE;
	}
	if (modern_cid_eq (cid, cids->record)) {
		return MODERN_ALLOC_RECORD;
	}
	if (modern_is_typed_data_alloc_cid (cids, cid)) {
		return MODERN_ALLOC_TYPED_DATA;
	}
	if (modern_cid_eq (cid, cids->type) || modern_cid_eq (cid, cids->function_type) || modern_cid_eq (cid, cids->record_type) || modern_cid_eq (cid, cids->type_parameter)) {
		return MODERN_ALLOC_CANONICAL_SET;
	}
	if (modern_cid_eq (cid, cids->weak_serialization_reference)) {
		return MODERN_ALLOC_EMPTY;
	}
	// Serializer::ReadCluster routes to an InstanceCluster only for the generic
	// instance class id or for user-defined class ids past the predefined range.
	// Every other predefined class id has its own cluster, and the ones with a
	// non-trivial alloc record are matched above; whatever falls through here is
	// a predefined class whose ReadAlloc is ReadAllocFixedSize (a bare count).
	// Treating it as an instance would consume the two extra Read<int32_t> words
	// and swallow the following cluster.
	if (cids->instance >= 0 && cid == cids->instance) {
		return MODERN_ALLOC_INSTANCE;
	}
	if (cids->num_predefined_cids > 0 && cid >= cids->num_predefined_cids) {
		return MODERN_ALLOC_INSTANCE;
	}
	return MODERN_ALLOC_SIMPLE;
}

static bool modern_skip_alloc(ClusterStream *s, const ModernCidCache *cids, int compressed_word_size, ModernClusterMeta *meta) {
	ut64 count = 0;
	const ModernAllocKind kind = modern_alloc_kind (cids, compressed_word_size, meta->cid);
	meta->alloc_kind = kind;
	switch (kind) {
	case MODERN_ALLOC_EMPTY:
		meta->count = 0;
		return true;
	case MODERN_ALLOC_SIMPLE:
		if (!cs_read_unsigned (s, &count)) {
			return false;
		}
		meta->count = count;
		return true;
	case MODERN_ALLOC_CANONICAL_SET:
		if (!cs_read_unsigned (s, &count)) {
			return false;
		}
		meta->count = count;
		if (meta->is_canonical) {
			return modern_skip_canonical_set (s, count);
		}
		return true;
	case MODERN_ALLOC_STRING:
		if (!cs_read_unsigned (s, &count)) {
			return false;
		}
		meta->count = count;
		for (ut64 i = 0; i < count; i++) {
			ut64 encoded = 0;
			if (!cs_read_unsigned (s, &encoded)) {
				return false;
			}
			modern_cluster_record_item (meta, encoded >> 1);
		}
		if (meta->is_canonical) {
			return modern_skip_canonical_set (s, count);
		}
		return true;
	case MODERN_ALLOC_MINT:
		if (!cs_read_unsigned (s, &count)) {
			return false;
		}
		meta->count = count;
		for (ut64 i = 0; i < count; i++) {
			int64_t value = 0;
			if (!cs_read_tagged64 (s, &value)) {
				return false;
			}
		}
		return true;
	case MODERN_ALLOC_ARRAY:
	case MODERN_ALLOC_WEAK_ARRAY:
	case MODERN_ALLOC_TYPE_ARGUMENTS:
	case MODERN_ALLOC_OBJECT_POOL:
	case MODERN_ALLOC_RODATA:
	case MODERN_ALLOC_EXCEPTION_HANDLERS:
	case MODERN_ALLOC_CONTEXT:
	case MODERN_ALLOC_CONTEXT_SCOPE:
	case MODERN_ALLOC_RECORD:
	case MODERN_ALLOC_TYPED_DATA:
	case MODERN_ALLOC_VARIABLE:
		if (!cs_read_unsigned (s, &count)) {
			return false;
		}
		meta->count = count;
		if ((kind == MODERN_ALLOC_VARIABLE || kind == MODERN_ALLOC_RECORD) && count) {
			meta->alloc_items = (ut64 *)calloc ((size_t)count, sizeof (ut64));
			if (!meta->alloc_items) {
				return false;
			}
		}
		for (ut64 i = 0; i < count; i++) {
			ut64 item = 0;
			if (!cs_read_unsigned (s, &item)) {
				return false;
			}
			if (meta->alloc_items) {
				meta->alloc_items[i] = item;
			}
			modern_cluster_record_item (meta, item);
		}
		if ((kind == MODERN_ALLOC_TYPE_ARGUMENTS || kind == MODERN_ALLOC_RODATA) && meta->is_canonical) {
			return modern_skip_canonical_set (s, count);
		}
		return true;
	case MODERN_ALLOC_CLASS:
		{
			ut64 predefined = 0;
			if (!cs_read_unsigned (s, &predefined)) {
				return false;
			}
			if (s->ctx && s->ctx->layout && s->ctx->layout->class_alloc_fixed) {
				meta->count = predefined;
				return true;
			}
			if (cids->num_predefined_cids > 0 && predefined > (ut64)cids->num_predefined_cids) {
				if (!cs_read_unsigned (s, &predefined)) {
					return false;
				}
			}
			meta->main_count = predefined;
			for (ut64 i = 0; i < predefined; i++) {
				ut32 cidv = 0;
				if (!cs_read_tagged32 (s, &cidv)) {
					return false;
				}
			}
			ut64 new_count = 0;
			if (!cs_read_unsigned (s, &new_count)) {
				return false;
			}
			meta->count = predefined + new_count;
			return true;
		}
	case MODERN_ALLOC_CODE:
		{
			if (!cs_read_unsigned (s, &count)) {
				return false;
			}
			meta->main_count = count;
			DartCodeAlloc encoding = s->ctx && s->ctx->layout? s->ctx->layout->code_alloc: DART_CODE_ALLOC_STATE_DEFERRED;
			if (encoding == DART_CODE_ALLOC_DEFERRED_ONLY) {
				ut64 deferred = 0;
				if (!cs_read_unsigned (s, &deferred)) {
					return false;
				}
				meta->count = count + deferred;
				return true;
			}
			meta->discarded_codes = (ut8 *)calloc ((size_t)count + 1, 1);
			for (ut64 i = 0; i < count; i++) {
				ut32 state_bits = 0;
				if (!cs_read_tagged32 (s, &state_bits)) {
					return false;
				}
				if (meta->discarded_codes && ((state_bits >> 3) & 1)) {
					meta->discarded_codes[i] = 1;
					meta->discarded_count++;
				}
			}
			ut64 deferred = 0;
			if (!cs_read_unsigned (s, &deferred)) {
				return false;
			}
			meta->count = count + deferred;
			for (ut64 i = 0; i < deferred; i++) {
				ut32 state_bits = 0;
				if (!cs_read_tagged32 (s, &state_bits)) {
					return false;
				}
			}
			return true;
		}
	case MODERN_ALLOC_INSTANCE:
		{
			ut32 nfo = 0;
			ut32 instance_size = 0;
			if (!cs_read_unsigned (s, &count)) {
				return false;
			}
			meta->count = count;
			if (!cs_read_tagged32 (s, &nfo)) {
				return false;
			}
			if (!cs_read_tagged32 (s, &instance_size)) {
				return false;
			}
			meta->next_field_offset_words = (int)nfo;
			return true;
		}
	case MODERN_ALLOC_UNKNOWN:
	default:
		return false;
	}
}

static ModernFillSpec modern_fill_spec(const ModernFillSpecRule *rule) {
	ModernFillSpec spec = { 0 };
	const int scalar_count = R_MIN (R_MAX (rule->scalar_count, 0), (int)R_ARRAY_SIZE (rule->scalars));
	spec.kind = rule->kind;
	spec.num_refs = rule->num_refs;
	spec.name_idx = rule->name_idx;
	spec.owner_idx = rule->owner_idx;
	spec.scalar_count = scalar_count;
	for (int i = 0; i < scalar_count; i++) {
		spec.scalars[i] = rule->scalars[i];
	}
	return spec;
}

static ModernFillSpec modern_fill_spec_kind(ModernFillKind kind) {
	return modern_fill_spec (&(ModernFillSpecRule){
		.kind = kind,
		.name_idx = -1,
		.owner_idx = -1,
	});
}

static ModernFillSpec modern_fill_spec_unknown(void) {
	return modern_fill_spec_kind (MODERN_FILL_UNKNOWN);
}

static ModernFillSpec modern_fill_spec_refs(int num_refs) {
	return modern_fill_spec (&(ModernFillSpecRule){
		.kind = MODERN_FILL_REFS,
		.num_refs = num_refs,
		.name_idx = -1,
		.owner_idx = -1,
	});
}

static ModernFillSpec modern_get_fill_spec(const ModernCidCache *cids, int cid) {
	if (modern_is_string_cid (cids, cid)) {
		return modern_fill_spec_kind (MODERN_FILL_NONE);
	}
	if (modern_cid_eq (cid, cids->class_)) {
		return modern_fill_spec (&(ModernFillSpecRule){
			.kind = MODERN_FILL_CLASS,
			.num_refs = 13,
			.name_idx = 0,
			.owner_idx = -1,
		});
	}
	if (modern_cid_eq (cid, cids->function)) {
		// AOT Function::ReadFill: ReadFromTo (4 refs: name, owner, signature,
		// data) + ReadUnsigned (code_index) + Read<uint32_t> kind_tag. On Dart 2.x
		// kind_tag is a Dart tagged varint, so read it as such; the token-position
		// word is only present with a non-product gen_snapshot (released Flutter
		// apps omit it). Newer snapshots keep the previous decoding.
		return modern_fill_spec (&(ModernFillSpecRule){
			.kind = MODERN_FILL_REFS,
			.num_refs = 4,
			.name_idx = 0,
			.owner_idx = 1,
			.scalar_count = 2,
			.scalars = { MODERN_SCALAR_UNSIGNED, cids->legacy_format? MODERN_SCALAR_TAGGED32: MODERN_SCALAR_RAW32 },
		});
	}
	if (modern_cid_eq (cid, cids->mint)) {
		return modern_fill_spec_kind (MODERN_FILL_NONE);
	}
	if (modern_cid_eq (cid, cids->double_)) {
		return modern_fill_spec (&(ModernFillSpecRule){
			.kind = MODERN_FILL_REFS,
			.name_idx = -1,
			.owner_idx = -1,
			.scalar_count = 1,
			.scalars = { MODERN_SCALAR_TAGGED64 },
		});
	}
	if (modern_cid_eq (cid, cids->code)) {
		return modern_fill_spec_kind (MODERN_FILL_CODE);
	}
	if (modern_cid_eq (cid, cids->object_pool)) {
		return modern_fill_spec_kind (MODERN_FILL_OBJECT_POOL);
	}
	if (modern_is_rodata_cid (cids, cid)) {
		return modern_fill_spec_kind (MODERN_FILL_INLINE_BYTES);
	}
	if (modern_is_array_cid (cids, cid)) {
		return modern_fill_spec_kind (MODERN_FILL_ARRAY);
	}
	if (modern_cid_eq (cid, cids->typed_data_view)) {
		return modern_fill_spec_refs (3);
	}
	if (modern_cid_eq (cid, cids->external_typed_data)) {
		return modern_fill_spec_refs (1);
	}
	if (modern_cid_eq (cid, cids->typed_data) || modern_cid_eq (cid, cids->native_pointer)) {
		return modern_fill_spec_kind (MODERN_FILL_TYPED_DATA);
	}
	int typed_rem = 0;
	if (modern_typed_data_internal_kind (cids, cid, &typed_rem)) {
		if (typed_rem == 0) {
			return modern_fill_spec_kind (MODERN_FILL_TYPED_DATA);
		}
		if (typed_rem == 1) {
			return modern_fill_spec_refs (3);
		}
		return modern_fill_spec_refs (1);
	}
	if (modern_cid_eq (cid, cids->growable_array)) {
		return modern_fill_spec_refs (3);
	}
	if (modern_cid_eq (cid, cids->type_arguments)) {
		return modern_fill_spec_kind (MODERN_FILL_TYPE_ARGUMENTS);
	}
	if (modern_cid_eq (cid, cids->exception_handlers)) {
		return modern_fill_spec_kind (MODERN_FILL_EXCEPTION_HANDLERS);
	}
	if (modern_cid_eq (cid, cids->context)) {
		return modern_fill_spec_kind (MODERN_FILL_CONTEXT);
	}
	if (modern_cid_eq (cid, cids->context_scope)) {
		return modern_fill_spec_kind (MODERN_FILL_CONTEXT_SCOPE);
	}
	if (modern_cid_eq (cid, cids->record)) {
		return modern_fill_spec_kind (MODERN_FILL_RECORD);
	}
	if (cids->closure_variable && modern_cid_eq (cid, cids->closure)) {
		return modern_fill_spec_kind (MODERN_FILL_CLOSURE);
	}
	if (modern_cid_eq (cid, cids->local_var_descriptors)) {
		return modern_fill_spec_kind (MODERN_FILL_LOCAL_VAR_DESCRIPTORS);
	}
	if (modern_cid_eq (cid, cids->patch_class)) {
		// FullAOT PatchClass layout differs across snapshot families. Before
		// Dart 3.0 UntaggedPatchClass serialised patched_class, origin_class and
		// script -- three refs up to to_snapshot (). Dart 3.0 dropped origin_class
		// (and renamed patched_class to wrapped_class), leaving wrapped_class and
		// script: two refs. The CID_SHIFT1 tag style spans that change (Dart
		// 2.14-3.3), so the count has to key off the Dart version rather than the
		// tag style -- 3.0-3.3 are CID_SHIFT1 yet already use the two-ref form, and
		// reading a third ref there desynced the fill stream and left the isolate
		// ObjectPool (a later cluster) undecodable.
		return modern_fill_spec_refs (cids->legacy_format? 3: 2);
	}
	static const ModernFillSpecRule rules[] = {
		{ DART_CID_TYPE_PARAMETERS, MODERN_FILL_REFS, 4, -1, -1, 0, { 0 } },
		{ DART_CID_CLOSURE_DATA, MODERN_FILL_REFS, 2, -1, -1, 1, { MODERN_SCALAR_UNSIGNED } },
		{ DART_CID_FFI_TRAMPOLINE_DATA, MODERN_FILL_REFS, 4, -1, -1, 2, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_UINT8 } },
		{ DART_CID_FIELD, MODERN_FILL_REFS, 4, 0, 1, 2, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_REFID } },
		{ DART_CID_SCRIPT, MODERN_FILL_REFS, 1, 0, -1, 1, { MODERN_SCALAR_TAGGED32 } },
		{ DART_CID_LIBRARY, MODERN_FILL_REFS, 10, 0, -1, 4, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32, MODERN_SCALAR_INT8, MODERN_SCALAR_UINT8 } },
		{ DART_CID_NAMESPACE, MODERN_FILL_REFS, 1, -1, -1, 0, { 0 } },
		{ DART_CID_KERNEL_PROGRAM_INFO, MODERN_FILL_REFS, 9, -1, -1, 0, { 0 } },
		{ DART_CID_WEAK_SERIALIZATION_REFERENCE, MODERN_FILL_REFS, 1, -1, -1, 0, { 0 } },
		{ DART_CID_WEAK_ARRAY, MODERN_FILL_WEAK_ARRAY, 0, -1, -1, 0, { 0 } },
		{ DART_CID_PC_DESCRIPTORS, MODERN_FILL_INLINE_BYTES, 0, -1, -1, 0, { 0 } },
		{ DART_CID_CODE_SOURCE_MAP, MODERN_FILL_INLINE_BYTES, 0, -1, -1, 0, { 0 } },
		{ DART_CID_COMPRESSED_STACK_MAPS, MODERN_FILL_INLINE_BYTES, 0, -1, -1, 0, { 0 } },
		{ DART_CID_EXCEPTION_HANDLERS, MODERN_FILL_EXCEPTION_HANDLERS, 0, -1, -1, 0, { 0 } },
		{ DART_CID_CONTEXT, MODERN_FILL_CONTEXT, 0, -1, -1, 0, { 0 } },
		{ DART_CID_CONTEXT_SCOPE, MODERN_FILL_CONTEXT_SCOPE, 0, -1, -1, 0, { 0 } },
		{ DART_CID_SENTINEL, MODERN_FILL_NONE, 0, -1, -1, 0, { 0 } },
		{ DART_CID_SINGLE_TARGET_CACHE, MODERN_FILL_REFS, 1, -1, -1, 2, { MODERN_SCALAR_TAGGED64, MODERN_SCALAR_TAGGED64 } },
		{ DART_CID_UNLINKED_CALL, MODERN_FILL_REFS, 2, 0, -1, 1, { MODERN_SCALAR_BOOL } },
		{ DART_CID_MONOMORPHIC_SMIABLE_CALL, MODERN_FILL_REFS, 0, -1, -1, 2, { MODERN_SCALAR_TAGGED64, MODERN_SCALAR_TAGGED64 } },
		{ DART_CID_ICDATA, MODERN_FILL_REFS, 3, -1, -1, 1, { MODERN_SCALAR_TAGGED32 } },
		{ DART_CID_MEGAMORPHIC_CACHE, MODERN_FILL_REFS, 4, -1, -1, 1, { MODERN_SCALAR_TAGGED32 } },
		{ DART_CID_SUBTYPE_TEST_CACHE, MODERN_FILL_REFS, 1, -1, -1, 2, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32 } },
		{ DART_CID_LOADING_UNIT, MODERN_FILL_REFS, 1, -1, -1, 1, { MODERN_SCALAR_TAGGED32 } },
		{ DART_CID_API_ERROR, MODERN_FILL_REFS, 1, -1, -1, 0, { 0 } },
		{ DART_CID_LANGUAGE_ERROR, MODERN_FILL_REFS, 4, -1, -1, 3, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_BOOL, MODERN_SCALAR_INT8 } },
		{ DART_CID_UNHANDLED_EXCEPTION, MODERN_FILL_REFS, 2, -1, -1, 0, { 0 } },
		{ DART_CID_UNWIND_ERROR, MODERN_FILL_REFS, 1, -1, -1, 1, { MODERN_SCALAR_BOOL } },
		{ DART_CID_LIBRARY_PREFIX, MODERN_FILL_REFS, 2, 0, -1, 2, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_BOOL } },
		{ DART_CID_TYPE_ARGUMENTS, MODERN_FILL_TYPE_ARGUMENTS, 0, -1, -1, 0, { 0 } },
		{ DART_CID_TYPE, MODERN_FILL_REFS, 3, -1, -1, 1, { MODERN_SCALAR_UNSIGNED } },
		// TypeRef::ReadFill is a bare ReadFromTo over {type_test_stub, type}. The
		// class id is only present in Dart 2.x tables (removed in 3.0).
		{ DART_CID_TYPE_REF, MODERN_FILL_REFS, 2, -1, -1, 0, { 0 } },
		// Serializer::Write<uint32_t/uint16_t> both use the Dart tagged
		// integer stream through BaseWriteStream::Raw.
		{ DART_CID_FUNCTION_TYPE, MODERN_FILL_REFS, 6, -1, -1, 3, { MODERN_SCALAR_UINT8, MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32 } },
		{ DART_CID_RECORD_TYPE, MODERN_FILL_REFS, 4, -1, -1, 1, { MODERN_SCALAR_UINT8 } },
		{ DART_CID_TYPE_PARAMETER, MODERN_FILL_REFS, 3, -1, -1, 3, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32, MODERN_SCALAR_UINT8 } },
		{ DART_CID_CLOSURE, MODERN_FILL_REFS, 6, -1, -1, 0, { 0 } },
		{ DART_CID_DOUBLE, MODERN_FILL_REFS, 0, -1, -1, 1, { MODERN_SCALAR_TAGGED64 } },
		{ DART_CID_FLOAT32X4, MODERN_FILL_REFS, 0, -1, -1, 4, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32 } },
		{ DART_CID_INT32X4, MODERN_FILL_REFS, 0, -1, -1, 4, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32 } },
		{ DART_CID_FLOAT64X2, MODERN_FILL_REFS, 0, -1, -1, 2, { MODERN_SCALAR_TAGGED64, MODERN_SCALAR_TAGGED64 } },
		{ DART_CID_RECORD, MODERN_FILL_RECORD, 0, -1, -1, 0, { 0 } },
		{ DART_CID_TYPED_DATA, MODERN_FILL_TYPED_DATA, 0, -1, -1, 0, { 0 } },
		{ DART_CID_CAPABILITY, MODERN_FILL_REFS, 0, -1, -1, 1, { MODERN_SCALAR_TAGGED64 } },
		{ DART_CID_RECEIVE_PORT, MODERN_FILL_REFS, 1, -1, -1, 1, { MODERN_SCALAR_TAGGED64 } },
		{ DART_CID_SEND_PORT, MODERN_FILL_REFS, 0, -1, -1, 2, { MODERN_SCALAR_TAGGED64, MODERN_SCALAR_TAGGED64 } },
		{ DART_CID_STACK_TRACE, MODERN_FILL_REFS, 2, -1, -1, 0, { 0 } },
		{ DART_CID_SUSPEND_STATE, MODERN_FILL_REFS, 2, -1, -1, 1, { MODERN_SCALAR_TAGGED32 } },
		{ DART_CID_REGEXP, MODERN_FILL_REFS, 6, -1, -1, 3, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_TAGGED32, MODERN_SCALAR_INT8 } },
		{ DART_CID_WEAK_PROPERTY, MODERN_FILL_REFS, 2, -1, -1, 0, { 0 } },
		{ DART_CID_WEAK_REFERENCE, MODERN_FILL_REFS, 2, -1, -1, 0, { 0 } },
		{ DART_CID_FUTURE_OR, MODERN_FILL_REFS, 2, -1, -1, 0, { 0 } },
		{ DART_CID_USER_TAG, MODERN_FILL_REFS, 1, 0, -1, 1, { MODERN_SCALAR_TAGGED64 } },
		{ DART_CID_TRANSFERABLE_TYPED_DATA, MODERN_FILL_NONE, 0, -1, -1, 0, { 0 } },
		{ DART_CID_MAP, MODERN_FILL_REFS, 5, -1, -1, 0, { 0 } },
		{ DART_CID_CONST_MAP, MODERN_FILL_REFS, 5, -1, -1, 0, { 0 } },
		{ DART_CID_SET, MODERN_FILL_REFS, 5, -1, -1, 0, { 0 } },
		{ DART_CID_CONST_SET, MODERN_FILL_REFS, 5, -1, -1, 0, { 0 } },
};
	// Dart 2.x serialized a few clusters with a different trailing field layout
	// than the newer format the table above encodes. Verified against the Dart
	// 2.18 AOT (kFullAOT, PRODUCT) serializer in runtime/vm/app_snapshot.cc.
	static const ModernFillSpecRule legacy_rules[] = {
		// FfiTrampolineData: ReadFromTo (4) + ReadUnsigned (callback_id).
		{ DART_CID_FFI_TRAMPOLINE_DATA, MODERN_FILL_REFS, 4, -1, -1, 1, { MODERN_SCALAR_UNSIGNED } },
		// TypeParameter: ReadFromTo (3) + Read<int32_t> + 3x Read<uint8_t>.
		{ DART_CID_TYPE_PARAMETER, MODERN_FILL_REFS, 3, -1, -1, 4, { MODERN_SCALAR_TAGGED32, MODERN_SCALAR_UINT8, MODERN_SCALAR_UINT8, MODERN_SCALAR_UINT8 } },
		// SubtypeTestCache::ReadFill reads only the cache_ ref.
		{ DART_CID_SUBTYPE_TEST_CACHE, MODERN_FILL_REFS, 1, -1, -1, 0, { 0 } },
};
	if (cids->legacy_format) {
		if (modern_cid_eq (cid, cids->type) && cids->legacy_type_combined_byte) {
			// Through Dart 2.18 Type::ReadFill has type_class_id followed by a
			// combined nullability/type-state byte. Dart 2.19 replaced those with
			// a single flags ReadUnsigned. Keeping the old byte for 2.19 shifts
			// every following fill cluster and makes the ObjectPool unreachable.
			return modern_fill_spec (&(ModernFillSpecRule){
				.kind = MODERN_FILL_REFS,
				.num_refs = 3,
				.name_idx = -1,
				.owner_idx = -1,
				.scalar_count = 2,
				.scalars = { MODERN_SCALAR_UNSIGNED, MODERN_SCALAR_UINT8 },
			});
		}
		for (size_t i = 0; i < R_ARRAY_SIZE (legacy_rules); i++) {
			if (modern_cid_of_kind (cids, legacy_rules[i].cid_kind) == cid) {
				return modern_fill_spec (&legacy_rules[i]);
			}
		}
	}
	for (size_t i = 0; i < R_ARRAY_SIZE (rules); i++) {
		if (modern_cid_of_kind (cids, rules[i].cid_kind) == cid) {
			return modern_fill_spec (&rules[i]);
		}
	}
	// Mirror ReadCluster: only the generic instance id and user-defined class
	// ids past the predefined range use the instance fill layout.
	if ((cids->instance >= 0 && cid == cids->instance) ||
		(cids->num_predefined_cids > 0 && cid >= cids->num_predefined_cids)) {
		return modern_fill_spec_kind (MODERN_FILL_INSTANCE);
	}
	return modern_fill_spec_unknown ();
}

static bool modern_skip_fill_refs(ClusterStream *s, const ModernClusterMeta *meta, const ModernFillSpec *spec) {
	for (ut64 i = 0; i < meta->count; i++) {
		for (int j = 0; j < spec->num_refs; j++) {
			ut64 ref = 0;
			if (!cs_read_ref_id (s, &ref)) {
				return false;
			}
		}
		for (int j = 0; j < spec->scalar_count; j++) {
			if (!modern_skip_scalar (s, spec->scalars[j])) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_skip_fill_array(ClusterStream *s, const ModernClusterMeta *meta) {
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 length = 0;
		ut64 ref = 0;
		if (!cs_read_unsigned (s, &length)) {
			return false;
		}
		if (!cs_read_ref_id (s, &ref)) {
			return false;
		}
		for (ut64 j = 0; j < length; j++) {
			if (!cs_read_ref_id (s, &ref)) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_skip_fill_weak_array(ClusterStream *s, const ModernClusterMeta *meta) {
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 length = 0;
		ut64 ref = 0;
		if (!cs_read_unsigned (s, &length)) {
			return false;
		}
		for (ut64 j = 0; j < length; j++) {
			if (!cs_read_ref_id (s, &ref)) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_skip_fill_type_arguments(ClusterStream *s, const ModernClusterMeta *meta) {
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 length = 0;
		ut64 ref = 0;
		ut32 tmp32 = 0;
		if (!cs_read_unsigned (s, &length)) {
			return false;
		}
		if (!cs_read_tagged32 (s, &tmp32)) {
			return false;
		}
		if (!cs_read_unsigned (s, &ref)) {
			return false;
		}
		if (!cs_read_ref_id (s, &ref)) {
			return false;
		}
		for (ut64 j = 0; j < length; j++) {
			if (!cs_read_ref_id (s, &ref)) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_skip_fill_exception_handlers(ClusterStream *s, const ModernClusterMeta *meta) {
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 raw = 0;
		ut64 ref = 0;
		ut32 tmp32 = 0;
		if (!cs_read_unsigned (s, &raw)) {
			return false;
		}
		ut64 length = raw >> 1;
		if (!cs_read_ref_id (s, &ref)) {
			return false;
		}
		for (ut64 j = 0; j < length; j++) {
			if (!cs_read_tagged32 (s, &tmp32)) {
				return false;
			}
			if (!cs_read_tagged32 (s, &tmp32)) {
				return false;
			}
			if (!modern_skip_n_bytes (s, 3)) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_skip_fill_context(ClusterStream *s, const ModernClusterMeta *meta) {
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 length = 0;
		ut64 ref = 0;
		if (!cs_read_unsigned (s, &length)) {
			return false;
		}
		if (!cs_read_ref_id (s, &ref)) {
			return false;
		}
		for (ut64 j = 0; j < length; j++) {
			if (!cs_read_ref_id (s, &ref)) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_skip_fill_context_scope(ClusterStream *s, const ModernClusterMeta *meta) {
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 length = 0;
		ut64 ref = 0;
		if (!cs_read_unsigned (s, &length)) {
			return false;
		}
		if (!modern_skip_n_bytes (s, 1)) {
			return false;
		}
		for (ut64 j = 0; j < length * 7; j++) {
			if (!cs_read_ref_id (s, &ref)) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_skip_fill_inline_bytes(ClusterStream *s, const ModernClusterMeta *meta) {
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 length = 0;
		if (!cs_read_unsigned (s, &length)) {
			return false;
		}
		if (!modern_skip_n_bytes (s, length)) {
			return false;
		}
	}
	return true;
}

static bool modern_skip_fill_typed_data(ClusterStream *s, const ModernCidCache *cids, const ModernClusterMeta *meta) {
	const int elem_size = modern_typed_data_element_size (cids, meta->cid);
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 length = 0;
		if (!cs_read_unsigned (s, &length)) {
			return false;
		}
		if (!modern_skip_n_bytes (s, length *(ut64)elem_size)) {
			return false;
		}
	}
	return true;
}

static bool modern_skip_fill_record(ClusterStream *s, const ModernClusterMeta *meta) {
	ClusterStream t = *s;
	ut64 min_fields = UT64_MAX;
	ut64 max_fields = 0;
	ut64 total_fields = 0;
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 shape = 0;
		ut64 ref = 0;
		if (!cs_read_unsigned (&t, &shape)) {
			return false;
		}
		ut64 fields = shape & 0xffffULL;
		if (meta->alloc_items && fields != meta->alloc_items[i]) {
			return false;
		}
		if (meta->alloc_items_count == meta->count && fields > meta->alloc_items_max) {
			return false;
		}
		for (ut64 j = 0; j < fields; j++) {
			if (!cs_read_ref_id (&t, &ref)) {
				return false;
			}
		}
		min_fields = R_MIN (min_fields, fields);
		max_fields = R_MAX (max_fields, fields);
		total_fields += fields;
	}
	if (meta->alloc_items_count == meta->count && (min_fields != meta->alloc_items_min || max_fields != meta->alloc_items_max || total_fields != meta->alloc_items_total)) {
		return false;
	}
	s->cursor = t.cursor;
	return true;
}

static bool modern_skip_fill_closure(ClusterStream *s, const ModernClusterMeta *meta) {
	if (!meta->alloc_items && meta->count) {
		return false;
	}
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 value = 0;
		if (!cs_read_unsigned (s, &value)) {
			return false;
		}
		for (ut64 j = 0; j < 3 + meta->alloc_items[i]; j++) {
			if (!cs_read_ref_id (s, &value)) {
				return false;
			}
		}
	}
	return true;
}

// LocalVarDescriptors::ReadFill: ReadUnsigned (num_entries), one name ref per
// entry, then per entry Read<int32_t> index_kind, three ReadTokenPosition
// (int32) and Read<int64_t> scope_id.
static bool modern_skip_fill_local_var_descriptors(ClusterStream *s, const ModernClusterMeta *meta) {
	if (!meta->alloc_items && meta->count) {
		return false;
	}
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 length = 0;
		ut64 ref = 0;
		ut32 tmp32 = 0;
		int64_t tmp64 = 0;
		if (!cs_read_unsigned (s, &length) || length != meta->alloc_items[i]) {
			return false;
		}
		for (ut64 j = 0; j < length; j++) {
			if (!cs_read_ref_id (s, &ref)) {
				return false;
			}
		}
		for (ut64 j = 0; j < length; j++) {
			for (int k = 0; k < 4; k++) {
				if (!cs_read_tagged32 (s, &tmp32)) {
					return false;
				}
			}
			if (!cs_read_tagged64 (s, &tmp64)) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_resync_fill_record(ClusterStream *s, const ModernClusterMeta *meta) {
	if (meta->alloc_items_count != meta->count || !meta->count) {
		return modern_skip_fill_record (s, meta);
	}
	ClusterStream original = *s;
	if (modern_skip_fill_record (s, meta)) {
		return true;
	}
	const ut64 start = original.cursor + 1;
	const ut64 limit = R_MIN (original.end, original.cursor + 0x20000);
	for (ut64 pos = start; pos < limit; pos++) {
		ClusterStream probe = original;
		probe.cursor = pos;
		if (modern_skip_fill_record (&probe, meta)) {
			s->cursor = probe.cursor;
			return true;
		}
	}
	return false;
}

static bool modern_skip_fill_string(ClusterStream *s, const ModernClusterMeta *meta) {
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 encoded = 0;
		if (!cs_read_unsigned (s, &encoded)) {
			return false;
		}
		ut64 length = encoded >> 1;
		bool is_two_byte = (encoded & 1) != 0;
		ut64 nbytes = is_two_byte? length * 2: length;
		if (!modern_skip_n_bytes (s, nbytes)) {
			return false;
		}
	}
	return true;
}

static int modern_target_word_size(DartCtx *ctx) {
	(void)ctx;
	return 8;
}

static ut64 modern_pool_entry_pool_offset(DartCtx *ctx, ut64 index) {
	ut64 word_size = (ut64)modern_target_word_size (ctx);
	return (2 * word_size) - 1 + (index * word_size);
}

static ut64 modern_pool_entry_pp_offset(DartCtx *ctx, ut64 index) {
	return modern_pool_entry_pool_offset (ctx, index) + 1;
}

static bool modern_read_pool_entry(ClusterStream *s, DartCtx *ctx, ut64 index, ModernPoolEntry *entry);

static bool modern_skip_fill_instance(DartCtx *ctx, ClusterStream *s, const ModernClusterMeta *meta) {
	ut64 bitmap = 0;
	if (!cs_read_unsigned (s, &bitmap)) {
		return false;
	}
	const int compressed_word_size = ctx && ctx->compressed_word_size? ctx->compressed_word_size: 4;
	const int header_words = 8 / compressed_word_size;
	int num_fields = meta->next_field_offset_words - header_words;
	if (num_fields < 0) {
		num_fields = 0;
	}
	for (ut64 i = 0; i < meta->count; i++) {
		for (int j = 0; j < num_fields; j++) {
			int field_word_idx = header_words + j;
			bool is_unboxed = ((bitmap >> field_word_idx) & 1ULL) != 0;
			if (is_unboxed) {
				ut32 tmp32 = 0;
				if (!cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32)) {
					return false;
				}
			} else {
				ut64 ref = 0;
				if (!cs_read_ref_id (s, &ref)) {
					return false;
				}
			}
		}
	}
	return true;
}

static bool modern_skip_fill_code(ClusterStream *s, const ModernClusterMeta *meta) {
	const DartVerLayout *layout = s && s->ctx? s->ctx->layout: NULL;
	const int num_refs = layout && layout->code_refs > 0? layout->code_refs: 6;
	const int leading_refs = layout? layout->code_leading_refs: 0;
	ut64 ref = 0;
	for (int i = 0; i < leading_refs; i++) {
		if (!cs_read_ref_id (s, &ref)) {
			return false;
		}
	}
	for (ut64 i = 0; i < meta->count; i++) {
		if (i < meta->main_count) {
			if (layout && layout->code_has_text_offset) {
				ut64 text_offset_delta = 0;
				if (!cs_read_unsigned (s, &text_offset_delta)) {
					return false;
				}
			}
			ut64 payload = 0;
			if (!cs_read_unsigned (s, &payload)) {
				return false;
			}
			if (meta->discarded_codes && meta->discarded_codes[i]) {
				if (!cs_read_ref_id (s, &ref)) {
					return false;
				}
				continue;
			}
		}
		for (int j = 0; j < num_refs; j++) {
			if (!cs_read_ref_id (s, &ref)) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_skip_fill_object_pool(ClusterStream *s, const ModernClusterMeta *meta) {
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 length = 0;
		if (!cs_read_unsigned (s, &length)) {
			return false;
		}
		for (ut64 j = 0; j < length; j++) {
			ModernPoolEntry entry;
			if (!modern_read_pool_entry (s, s->ctx, j, &entry)) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_class_is_top_level(const DartVerLayout *layout, ut32 cid) {
	const ut32 offset = layout && layout->class_top_level_cid20? 1U << 20: 1U << 16;
	return cid >= offset;
}

static bool modern_skip_fill_class(ClusterStream *s, const ModernClusterMeta *meta, const ModernFillSpec *spec) {
	for (ut64 j = 0; j < meta->count; j++) {
		ut32 class_id = 0;
		ut32 tmp32 = 0;
		for (int k = 0; k < spec->num_refs; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
		}
		if (!cs_read_tagged32 (s, &class_id) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32)) {
			return false;
		}
		bool is_predefined = j < meta->main_count;
		bool is_top_level = modern_class_is_top_level (s->ctx? s->ctx->layout: NULL, class_id);
		if (is_predefined || !is_top_level) {
			ut64 bitmap = 0;
			if (!cs_read_unsigned (s, &bitmap)) {
				return false;
			}
		}
	}
	return true;
}

static bool modern_skip_fill_by_kind(ClusterStream *s, const ModernCidCache *cids, const ModernClusterMeta *meta, const ModernFillSpec *spec) {
	switch (spec->kind) {
	case MODERN_FILL_REFS:
		return modern_skip_fill_refs (s, meta, spec);
	case MODERN_FILL_CLASS:
		return modern_skip_fill_class (s, meta, spec);
	case MODERN_FILL_ARRAY:
		return modern_skip_fill_array (s, meta);
	case MODERN_FILL_WEAK_ARRAY:
		return modern_skip_fill_weak_array (s, meta);
	case MODERN_FILL_TYPE_ARGUMENTS:
		return modern_skip_fill_type_arguments (s, meta);
	case MODERN_FILL_EXCEPTION_HANDLERS:
		return modern_skip_fill_exception_handlers (s, meta);
	case MODERN_FILL_CONTEXT:
		return modern_skip_fill_context (s, meta);
	case MODERN_FILL_CONTEXT_SCOPE:
		return modern_skip_fill_context_scope (s, meta);
	case MODERN_FILL_CODE:
		return modern_skip_fill_code (s, meta);
	case MODERN_FILL_OBJECT_POOL:
		return modern_skip_fill_object_pool (s, meta);
	case MODERN_FILL_INLINE_BYTES:
		return modern_skip_fill_inline_bytes (s, meta);
	case MODERN_FILL_TYPED_DATA:
		return modern_skip_fill_typed_data (s, cids, meta);
	case MODERN_FILL_RECORD:
		return modern_resync_fill_record (s, meta);
	case MODERN_FILL_CLOSURE:
		return modern_skip_fill_closure (s, meta);
	case MODERN_FILL_LOCAL_VAR_DESCRIPTORS:
		return modern_skip_fill_local_var_descriptors (s, meta);
	case MODERN_FILL_INSTANCE:
		return modern_skip_fill_instance (s->ctx, s, meta);
	case MODERN_FILL_NONE:
		return true;
	default:
		return false;
	}
}

static bool modern_read_cluster_tags(ClusterStream *s, DartCtx *ctx, ut32 *out) {
	(void)ctx;
	return cs_read_tagged32 (s, out);
}

static bool modern_cluster_is_canonical(const DartCtx *ctx, ut32 tags) {
	if (ctx && ctx->layout && ctx->layout->tag_style == DART_TAG_STYLE_CID_SHIFT1) {
		return (tags & 1) != 0;
	}
	return ((tags >> 1) & 1) != 0;
}

static bool modern_cluster_is_immutable(const DartCtx *ctx, ut32 tags) {
	return ctx && ctx->layout && ctx->layout->tag_style == DART_TAG_STYLE_OBJECT_HEADER && (tags & (1 << 6)) != 0;
}

// Shared alloc/fill cluster walker.
//
// Every consumer below reads the same stream the same way: for each cluster a
// tag word, then an alloc record, and once every cluster is allocated a second
// pass of fill records. They differ only in which cluster classes they care
// about, so each registers a table of readers keyed by class and the walker
// skips over everything else, keeping the stream in sync without the consumer
// having to know the encoding of the classes it ignores.
typedef struct ModernWalk ModernWalk;

typedef bool(*ModernAllocFn)(ModernWalk *w, ClusterStream *s, ModernClusterMeta *m);
typedef bool(*ModernFillFn)(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m);

typedef struct {
	DartCidKind kind;
	ModernAllocFn read;
} ModernAllocHandler;

typedef struct {
	DartCidKind kind;
	ModernFillFn read;
} ModernFillHandler;

struct ModernWalk {
	DartCtx *ctx;
	ModernCidCache cids;
	ModernClusterMeta *meta;
	ut64 num_clusters;
	ut64 first_ref;
	void *user;
	const char *what;
	// Null-terminated; a class with no reader is skipped.
	const ModernAllocHandler *alloc_handlers;
	const ModernFillHandler *fill_handlers;
	// String clusters get their own readers rather than a table entry: they
	// cover three class ids, and whether their characters are in the stream at
	// all depends on pointer compression.
	ModernAllocFn on_string_alloc;
	ModernFillFn on_string_fill;
	// A truncated fill stream still leaves every earlier cluster usable, so the
	// summary walk records the failure and keeps its results; walks that decode
	// object contents cannot trust anything past the break and give up instead.
	bool keep_partial_fill;
};

static void modern_walk_init(ModernWalk *w, DartCtx *ctx, const char *what, ModernClusterMeta *meta, ut64 num_clusters, ut64 first_ref) {
	memset (w, 0, sizeof (*w));
	w->ctx = ctx;
	w->cids = modern_cid_cache_init (ctx->layout);
	w->meta = meta;
	w->num_clusters = num_clusters;
	w->first_ref = first_ref;
	w->what = what;
}

static bool modern_walk_fail(const ModernWalk *w, const char *phase, ut64 cluster, ut64 off, int cid) {
	if (w->ctx->verbose > 0) {
		fprintf (stderr, "[r2flutter] %s %s: failed cid=%d cluster=%" PFMT64u " off=0x%" PFMT64x "\n", w->what, phase, cid, cluster, off);
	}
	return false;
}

// With pointer compression off, Dart moves six classes into the read-only data
// image -- the three code-metadata blobs and the three string classes, exactly
// Serializer::ReadOnlyObjectType (). Their bytes live in the image, so the
// cluster carries image offsets in its alloc record and emits no fill records
// at all. With compression on the same classes are ordinary clusters carrying
// their bytes inline, which is why this cannot be decided from the class id.
static bool modern_walk_is_rodata(const ModernWalk *w, int cid) {
	if (w->ctx->compressed_word_size != 8) {
		return false;
	}
	return modern_is_string_cid (&w->cids, cid) || modern_is_rodata_cid (&w->cids, cid);
}

static bool modern_walk_strings_inline(const ModernWalk *w, int cid) {
	return modern_is_string_cid (&w->cids, cid) && !modern_walk_is_rodata (w, cid);
}

static ModernAllocFn modern_walk_alloc_reader(const ModernWalk *w, int cid) {
	if (modern_walk_strings_inline (w, cid)) {
		return w->on_string_alloc;
	}
	for (const ModernAllocHandler *h = w->alloc_handlers; h && h->read; h++) {
		if (modern_cid_eq (cid, modern_cid_of_kind (&w->cids, h->kind))) {
			return h->read;
		}
	}
	return NULL;
}

static ModernFillFn modern_walk_fill_reader(const ModernWalk *w, int cid) {
	if (modern_walk_strings_inline (w, cid)) {
		return w->on_string_fill;
	}
	for (const ModernFillHandler *h = w->fill_handlers; h && h->read; h++) {
		if (modern_cid_eq (cid, modern_cid_of_kind (&w->cids, h->kind))) {
			return h->read;
		}
	}
	return NULL;
}

static bool modern_walk_read_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, m->cid);
	if (modern_walk_is_rodata (w, m->cid)) {
		return true;
	}
	const ModernFillFn read = modern_walk_fill_reader (w, m->cid);
	if (read) {
		return read (w, s, m);
	}
	if (modern_walk_strings_inline (w, m->cid)) {
		return modern_skip_fill_string (s, m);
	}
	return modern_skip_fill_by_kind (s, &w->cids, m, &spec);
}

static bool modern_walk_alloc(ModernWalk *w, ClusterStream *s) {
	ut64 next_ref = w->first_ref;
	for (ut64 i = 0; i < w->num_clusters; i++) {
		ModernClusterMeta *m = &w->meta[i];
		ut32 tags = 0;
		m->tag_offset = s->cursor;
		if (!modern_read_cluster_tags (s, w->ctx, &tags)) {
			return modern_walk_fail (w, "alloc tag", i, s->cursor, -1);
		}
		m->cid = (int)dart_cid_from_tags (w->ctx, tags);
		m->is_canonical = modern_cluster_is_canonical (w->ctx, tags);
		m->is_immutable = modern_cluster_is_immutable (w->ctx, tags);
		m->start_ref = next_ref;
		m->alloc_offset = s->cursor;
		const ModernAllocFn read = modern_walk_alloc_reader (w, m->cid);
		const bool ok = read
			? read (w, s, m)
			: modern_skip_alloc (s, &w->cids, w->ctx->compressed_word_size, m);
		if (!ok) {
			return modern_walk_fail (w, "alloc", i, s->cursor, m->cid);
		}
		m->alloc_end = s->cursor;
		next_ref += m->count;
	}
	return true;
}

static bool modern_walk_fill(ModernWalk *w, ClusterStream *s) {
	for (ut64 i = 0; i < w->num_clusters; i++) {
		ModernClusterMeta *m = &w->meta[i];
		const ModernFillSpec spec = modern_get_fill_spec (&w->cids, m->cid);
		m->fill_kind = spec.kind;
		m->fill_offset = s->cursor;
		bool ok = true;
		if (modern_walk_is_rodata (w, m->cid)) {
			m->fill_kind = MODERN_FILL_NONE;
		}
		if (spec.kind == MODERN_FILL_UNKNOWN && !m->count) {
			// An empty cluster of an unrecognised class contributes no bytes,
			// so not knowing its layout costs nothing.
			m->fill_kind = MODERN_FILL_NONE;
		} else {
			ok = modern_walk_read_fill (w, s, m);
		}
		m->fill_parsed = true;
		m->fill_ok = ok;
		m->fill_end = s->cursor;
		if (!ok) {
			modern_walk_fail (w, "fill", i, s->cursor, m->cid);
			return w->keep_partial_fill;
		}
	}
	return true;
}

static bool modern_walk_run(ModernWalk *w, ClusterStream *s) {
	return modern_walk_alloc (w, s) && modern_walk_fill (w, s);
}

// Second entry point, for consumers that already have parsed metadata and read
// each cluster from its own recorded fill offset instead of one continuous
// stream. Nothing downstream depends on the cursor, so classes without a reader
// need no skipping and one cluster failing does not invalidate the others.
static void modern_walk_fill_recorded(ModernWalk *w, const ModernClusterMeta *meta, ut64 num_clusters) {
	for (ut64 i = 0; i < num_clusters; i++) {
		const ModernClusterMeta *m = &meta[i];
		if (!m->fill_parsed || !m->fill_ok || m->fill_offset >= m->fill_end || !m->count) {
			continue;
		}
		const ModernFillFn read = modern_walk_fill_reader (w, m->cid);
		if (!read) {
			continue;
		}
		ClusterStream s = {
			.ctx = w->ctx,
			.cursor = m->fill_offset,
			.end = m->fill_end,
};
		(void)read (w, &s, m);
	}
}

static const char *modern_pool_entry_type_name(ut8 type) {
	switch (type) {
	case 0:
		return "immediate";
	case 1:
		return "tagged_object";
	case 2:
		return "native_function";
	case 3:
		return "immediate128";
	default:
		return "unknown";
	}
}

static const char *modern_pool_entry_patch_name(ut8 patch) {
	return patch? "not_patchable": "patchable";
}

static const char *modern_pool_entry_behavior_name(ut8 behavior) {
	switch (behavior) {
	case 0:
		return "snapshotable";
	case 1:
		return "not_snapshotable";
	case 2:
		return "reset_to_bootstrap_native";
	case 3:
		return "reset_to_switchable_call_miss";
	case 4:
		return "set_to_zero";
	default:
		return "unknown";
	}
}

static const char *modern_resolve_ref_name(const ModernRefNameMap *names, ut64 ref, int depth);
static char *modern_build_full_name(DartCtx *ctx, const char *owner_name, const char *method_name);
static bool modern_read_cluster_string_full(ClusterStream *s, char **out, ut32 *out_len, ut32 *out_flags, ut64 *out_payload_addr);
static bool modern_read_cluster_string(ClusterStream *s, char **out);
static ut64 modern_load_rodata_strings(DartCtx *ctx, const ModernClusterMeta *meta, ut64 num_clusters, ut64 snapshot_base, ut64 snapshot_len, char **strings_by_ref, ut64 *string_addr_by_ref, ut64 refs_count);
static bool modern_load_vm_base_strings(DartCtx *ctx, char **strings_by_ref, ut64 *string_addr_by_ref, ut64 refs_count);

static void modern_resolved_ref_fini(ModernResolvedRef *resolved) {
	if (!resolved) {
		return;
	}
	free (resolved->name);
	memset (resolved, 0, sizeof (*resolved));
	resolved->cid = -1;
	resolved->code_index = UT64_MAX;
}

static bool modern_decode_pool_entry(ClusterStream *s, DartCtx *ctx, ut8 type, ut8 behavior, ut64 *out_ref, ut64 *out_raw) {
	if (out_ref) {
		*out_ref = 0;
	}
	if (out_raw) {
		*out_raw = 0;
	}
	if (behavior != 0) {
		return true;
	}
	switch (type) {
	case 0:
		{
			(void)ctx;
			int64_t imm = 0;
			if (!cs_read_tagged64 (s, &imm)) {
				return false;
			}
			if (out_raw) {
				*out_raw = (ut64)imm;
			}
			return true;
		}
	case 1:
		return cs_read_ref_id (s, out_ref);
	case 2:
		return true;
	default:
		return false;
	}
}

static bool modern_read_pool_entry(ClusterStream *s, DartCtx *ctx, ut64 index, ModernPoolEntry *entry) {
	if (!s || !entry) {
		return false;
	}
	memset (entry, 0, sizeof (*entry));
	entry->index = index;
	entry->stream_offset = s->cursor;
	entry->resolved.cid = -1;
	entry->resolved.code_index = UT64_MAX;
	if (!cs_read_u8 (s, &entry->bits)) {
		return false;
	}
	DartPoolEncoding encoding = ctx && ctx->layout? ctx->layout->pool_encoding: DART_POOL_ENCODING_MODERN;
	if (encoding == DART_POOL_ENCODING_LOW7 || encoding == DART_POOL_ENCODING_LOW7_SWAPPED) {
		// Dart 2.10-3.2 packs the type into bits [0,7) and patchability into
		// bit 7, without a behavior field. Dart 3.2 swaps the values assigned to
		// immediate and tagged entries. Remap both eras to the internal modern
		// convention: 0 immediate, 1 tagged_object, 2 payload-less native.
		const ut8 raw_type = entry->bits & 0x7f;
		entry->patch = (entry->bits >> 7) & 1;
		entry->behavior = 0;
		if (raw_type > 1) {
			entry->type = 2; // native / switchable / megamorphic: no payload
		} else if (encoding == DART_POOL_ENCODING_LOW7_SWAPPED) {
			entry->type = raw_type;
		} else {
			entry->type = raw_type ^ 1;
		}
	} else {
		entry->type = entry->bits & 0x0f;
		entry->patch = (entry->bits >> 4) & 1;
		entry->behavior = entry->bits >> 5;
	}
	entry->value_offset = s->cursor;
	return modern_decode_pool_entry (s, ctx, entry->type, entry->behavior, &entry->ref, &entry->raw);
}

static ut64 modern_resolver_ref_count(const ModernClusterMeta *meta, ut64 num_clusters, ut64 num_base_objects) {
	ut64 refs_count = num_base_objects + 1;
	for (ut64 i = 0; i < num_clusters; i++) {
		ut64 end = meta[i].start_ref + meta[i].count;
		if (end > refs_count) {
			refs_count = end;
		}
	}
	return refs_count + 16;
}

static const ModernClusterMeta *modern_resolver_cluster_for_ref(const ModernRefResolver *resolver, ut64 ref) {
	if (!resolver || !resolver->meta || !ref) {
		return NULL;
	}
	if (ref < resolver->refs_count && resolver->cluster_by_ref) {
		return resolver->cluster_by_ref[ref];
	}
	for (ut64 i = 0; i < resolver->num_clusters; i++) {
		const ModernClusterMeta *meta = &resolver->meta[i];
		if (ref >= meta->start_ref && ref < meta->start_ref + meta->count) {
			return meta;
		}
	}
	return NULL;
}

static void modern_resolver_free_strings(char **strings_by_ref, ut64 refs_count) {
	if (!strings_by_ref) {
		return;
	}
	for (ut64 i = 0; i < refs_count; i++) {
		free (strings_by_ref[i]);
	}
	free (strings_by_ref);
}

static void modern_ref_resolver_fini(ModernRefResolver *resolver) {
	if (!resolver) {
		return;
	}
	free (resolver->cluster_by_ref);
	modern_resolver_free_strings (resolver->strings_by_ref, resolver->refs_count);
	free (resolver->string_addr_by_ref);
	free (resolver->string_flags_by_ref);
	free (resolver->class_name_ref);
	free (resolver->class_id_by_ref);
	free (resolver->library_name_ref);
	free (resolver->patch_wrapped_ref);
	free (resolver->function_name_ref);
	free (resolver->function_owner_ref);
	free (resolver->function_code_index);
	free (resolver->field_name_ref);
	free (resolver->field_owner_ref);
	memset (resolver, 0, sizeof (*resolver));
}

static bool modern_resolver_read_class_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	ModernRefResolver *resolver = (ModernRefResolver *)w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, meta->cid);
	ut64 ref = meta->start_ref;
	for (ut64 j = 0; j < meta->count; j++, ref++) {
		ut64 name_ref = 0;
		ut32 class_id = 0;
		ut32 tmp32 = 0;
		for (int k = 0; k < spec.num_refs; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
			if (k == 0) {
				name_ref = rv;
			}
		}
		if (!cs_read_tagged32 (s, &class_id) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32)) {
			return false;
		}
		bool is_predefined = j < meta->main_count;
		bool is_top_level = modern_class_is_top_level (w->ctx? w->ctx->layout: NULL, class_id);
		if (is_predefined || !is_top_level) {
			ut64 bitmap = 0;
			if (!cs_read_unsigned (s, &bitmap)) {
				return false;
			}
		}
		if (ref < resolver->refs_count) {
			resolver->class_name_ref[ref] = name_ref;
			resolver->class_id_by_ref[ref] = class_id;
		}
	}
	return true;
}

static bool modern_resolver_read_function_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	ModernRefResolver *resolver = (ModernRefResolver *)w->user;
	ut64 ref = meta->start_ref;
	for (ut64 j = 0; j < meta->count; j++, ref++) {
		ut64 name_ref = 0;
		ut64 owner_ref = 0;
		ut64 sig_ref = 0;
		ut64 data_ref = 0;
		ut64 code_index = 0;
		ut32 kind_tag = 0;
		if (!cs_read_ref_id (s, &name_ref) || !cs_read_ref_id (s, &owner_ref) || !cs_read_ref_id (s, &sig_ref) || !cs_read_ref_id (s, &data_ref) || !cs_read_unsigned (s, &code_index) || !cs_read_tagged32 (s, &kind_tag)) {
			return false;
		}
		(void)sig_ref;
		(void)data_ref;
		(void)kind_tag;
		if (ref < resolver->refs_count) {
			resolver->function_name_ref[ref] = name_ref;
			resolver->function_owner_ref[ref] = owner_ref;
			resolver->function_code_index[ref] = code_index? code_index - 1: UT64_MAX;
		}
	}
	return true;
}

static bool modern_resolver_read_field_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	ModernRefResolver *resolver = w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, meta->cid);
	for (ut64 j = 0; j < meta->count; j++) {
		ut64 name_ref = 0;
		ut64 owner_ref = 0;
		for (int k = 0; k < spec.num_refs; k++) {
			ut64 ref = 0;
			if (!cs_read_ref_id (s, &ref)) {
				return false;
			}
			if (k == spec.name_idx) {
				name_ref = ref;
			} else if (k == spec.owner_idx) {
				owner_ref = ref;
			}
		}
		for (int k = 0; k < spec.scalar_count; k++) {
			if (!modern_skip_scalar (s, spec.scalars[k])) {
				return false;
			}
		}
		const ut64 ref = meta->start_ref + j;
		if (ref < resolver->refs_count) {
			resolver->field_name_ref[ref] = name_ref;
			resolver->field_owner_ref[ref] = owner_ref;
		}
	}
	return true;
}

static bool modern_resolver_read_library_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	ModernRefResolver *resolver = (ModernRefResolver *)w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, meta->cid);
	ut64 ref = meta->start_ref;
	for (ut64 j = 0; j < meta->count; j++, ref++) {
		ut64 name_ref = 0;
		for (int k = 0; k < spec.num_refs; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
			if (k == 0) {
				name_ref = rv;
			}
		}
		for (int k = 0; k < spec.scalar_count; k++) {
			if (!modern_skip_scalar (s, spec.scalars[k])) {
				return false;
			}
		}
		if (ref < resolver->refs_count) {
			resolver->library_name_ref[ref] = name_ref;
		}
	}
	return true;
}

static bool modern_resolver_read_patch_class_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	ModernRefResolver *resolver = (ModernRefResolver *)w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, meta->cid);
	ut64 ref = meta->start_ref;
	for (ut64 j = 0; j < meta->count; j++, ref++) {
		ut64 wrapped_ref = 0;
		for (int k = 0; k < spec.num_refs; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
			if (!k) {
				wrapped_ref = rv;
			}
		}
		if (ref < resolver->refs_count) {
			resolver->patch_wrapped_ref[ref] = wrapped_ref;
		}
	}
	return true;
}

static bool modern_read_strings_into(ClusterStream *s, const ModernClusterMeta *meta, char **strings_by_ref, ut64 *string_addr_by_ref, ut32 *string_flags_by_ref, ut64 refs_count) {
	ut64 ref = meta->start_ref;
	for (ut64 j = 0; j < meta->count; j++, ref++) {
		char *value = NULL;
		ut32 length = 0;
		ut32 flags = 0;
		ut64 payload_addr = 0;
		if (!modern_read_cluster_string_full (s, &value, &length, &flags, &payload_addr)) {
			return false;
		}
		if (ref < refs_count) {
			free (strings_by_ref[ref]);
			strings_by_ref[ref] = value;
			if (string_addr_by_ref) {
				string_addr_by_ref[ref] = payload_addr;
			}
			if (string_flags_by_ref) {
				string_flags_by_ref[ref] = flags;
			}
		} else {
			free (value);
		}
	}
	return true;
}

static bool modern_resolver_read_strings(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	ModernRefResolver *resolver = (ModernRefResolver *)w->user;
	return modern_read_strings_into (s, meta, resolver->strings_by_ref, resolver->string_addr_by_ref, resolver->string_flags_by_ref, resolver->refs_count);
}

static bool modern_direct_resolver_read_strings(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	ModernDirectStringResolver *resolver = (ModernDirectStringResolver *)w->user;
	return modern_read_strings_into (s, meta, resolver->strings_by_ref, resolver->string_addr_by_ref, NULL, resolver->refs_count);
}

static const ModernFillHandler modern_resolver_fill_handlers[] = {
	{ DART_CID_CLASS, modern_resolver_read_class_fill },
	{ DART_CID_FUNCTION, modern_resolver_read_function_fill },
	{ DART_CID_FIELD, modern_resolver_read_field_fill },
	{ DART_CID_LIBRARY, modern_resolver_read_library_fill },
	{ DART_CID_PATCH_CLASS, modern_resolver_read_patch_class_fill },
	{ 0, NULL },
};

static bool modern_ref_resolver_init(ModernRefResolver *resolver, DartCtx *ctx, const ModernClusterMeta *meta, ut64 num_clusters, ut64 num_base_objects) {
	if (!resolver || !ctx || !meta || !num_clusters) {
		return false;
	}
	memset (resolver, 0, sizeof (*resolver));
	resolver->ctx = ctx;
	resolver->meta = meta;
	resolver->num_clusters = num_clusters;
	resolver->num_base_objects = num_base_objects;
	resolver->refs_count = modern_resolver_ref_count (meta, num_clusters, num_base_objects);
	resolver->cluster_by_ref = (const ModernClusterMeta **)calloc ((size_t)resolver->refs_count, sizeof (ModernClusterMeta *));
	resolver->strings_by_ref = (char **)calloc ((size_t)resolver->refs_count, sizeof (char *));
	resolver->string_addr_by_ref = (ut64 *)calloc ((size_t)resolver->refs_count, sizeof (ut64));
	resolver->string_flags_by_ref = (ut32 *)calloc ((size_t)resolver->refs_count, sizeof (ut32));
	resolver->class_name_ref = (ut64 *)calloc ((size_t)resolver->refs_count, sizeof (ut64));
	resolver->class_id_by_ref = (ut32 *)calloc ((size_t)resolver->refs_count, sizeof (ut32));
	resolver->library_name_ref = (ut64 *)calloc ((size_t)resolver->refs_count, sizeof (ut64));
	resolver->patch_wrapped_ref = (ut64 *)calloc ((size_t)resolver->refs_count, sizeof (ut64));
	resolver->function_name_ref = (ut64 *)calloc ((size_t)resolver->refs_count, sizeof (ut64));
	resolver->function_owner_ref = (ut64 *)calloc ((size_t)resolver->refs_count, sizeof (ut64));
	resolver->function_code_index = (ut64 *)calloc ((size_t)resolver->refs_count, sizeof (ut64));
	resolver->field_name_ref = (ut64 *)calloc ((size_t)resolver->refs_count, sizeof (ut64));
	resolver->field_owner_ref = (ut64 *)calloc ((size_t)resolver->refs_count, sizeof (ut64));
	if (!resolver->cluster_by_ref || !resolver->strings_by_ref || !resolver->string_addr_by_ref || !resolver->string_flags_by_ref || !resolver->class_name_ref || !resolver->class_id_by_ref || !resolver->library_name_ref || !resolver->patch_wrapped_ref || !resolver->function_name_ref || !resolver->function_owner_ref || !resolver->function_code_index || !resolver->field_name_ref || !resolver->field_owner_ref) {
		modern_ref_resolver_fini (resolver);
		return false;
	}
	for (ut64 i = 0; i < resolver->refs_count; i++) {
		resolver->function_code_index[i] = UT64_MAX;
	}
	for (ut64 i = 0; i < num_clusters; i++) {
		const ModernClusterMeta *m = &meta[i];
		ut64 end = m->start_ref + m->count;
		if (end > resolver->refs_count) {
			end = resolver->refs_count;
		}
		for (ut64 ref = m->start_ref; ref < end; ref++) {
			resolver->cluster_by_ref[ref] = m;
		}
	}
	modern_load_vm_base_strings (ctx, resolver->strings_by_ref, resolver->string_addr_by_ref, resolver->refs_count);
	ModernWalk w;
	modern_walk_init (&w, ctx, "ref resolver", NULL, 0, 0);
	w.fill_handlers = modern_resolver_fill_handlers;
	w.on_string_fill = modern_resolver_read_strings;
	w.user = resolver;
	modern_walk_fill_recorded (&w, meta, num_clusters);
	// Uncompressed snapshots keep field and owner names in the data image.
	const ut64 bases[] = { ctx->iso_data, ctx->vm_data };
	for (size_t i = 0; i < R_ARRAY_SIZE (bases); i++) {
		DartSnapshotHeader sh = { 0 };
		ut64 base = bases[i];
		if (base && dart_snapshot_header_read (ctx, base, &sh) && sh.ok && sh.cluster_start == meta[0].tag_offset) {
			modern_load_rodata_strings (ctx, meta, num_clusters, base, sh.total_len, resolver->strings_by_ref, resolver->string_addr_by_ref, resolver->refs_count);
			break;
		}
	}
	return true;
}

static void modern_direct_string_resolver_fini(ModernDirectStringResolver *resolver) {
	if (!resolver) {
		return;
	}
	modern_resolver_free_strings (resolver->strings_by_ref, resolver->refs_count);
	free (resolver->string_addr_by_ref);
	memset (resolver, 0, sizeof (*resolver));
}

static bool modern_direct_string_resolver_init(ModernDirectStringResolver *resolver, DartCtx *ctx, const ModernClusterMeta *meta, ut64 num_clusters, ut64 num_base_objects, ut64 snapshot_base, ut64 snapshot_len) {
	if (!resolver || !ctx || !meta || !num_clusters) {
		return false;
	}
	memset (resolver, 0, sizeof (*resolver));
	resolver->refs_count = modern_resolver_ref_count (meta, num_clusters, num_base_objects);
	resolver->strings_by_ref = (char **)calloc ((size_t)resolver->refs_count, sizeof (char *));
	resolver->string_addr_by_ref = (ut64 *)calloc ((size_t)resolver->refs_count, sizeof (ut64));
	if (!resolver->strings_by_ref || !resolver->string_addr_by_ref) {
		modern_direct_string_resolver_fini (resolver);
		return false;
	}
	if (snapshot_base != ctx->vm_data) {
		modern_load_vm_base_strings (ctx, resolver->strings_by_ref, resolver->string_addr_by_ref, resolver->refs_count);
	}
	ModernWalk w;
	modern_walk_init (&w, ctx, "direct string resolver", NULL, 0, 0);
	w.on_string_fill = modern_direct_resolver_read_strings;
	w.user = resolver;
	modern_walk_fill_recorded (&w, meta, num_clusters);
	modern_load_rodata_strings (ctx, meta, num_clusters, snapshot_base, snapshot_len, resolver->strings_by_ref, resolver->string_addr_by_ref, resolver->refs_count);
	return true;
}

static const char *modern_ref_kind_for_meta(const ModernCidCache *cids, const ModernClusterMeta *meta) {
	if (!meta) {
		return "base_object";
	}
	if (modern_is_string_cid (cids, meta->cid)) {
		return "string";
	}
	if (modern_cid_eq (meta->cid, cids->class_)) {
		return "class";
	}
	if (modern_cid_eq (meta->cid, cids->function)) {
		return "function";
	}
	if (modern_cid_eq (meta->cid, cids->field)) {
		return "field";
	}
	if (modern_cid_eq (meta->cid, cids->library)) {
		return "library";
	}
	if (modern_cid_eq (meta->cid, cids->code)) {
		return "code";
	}
	if (modern_cid_eq (meta->cid, cids->object_pool)) {
		return "object_pool";
	}
	return modern_alloc_kind_name (meta->alloc_kind);
}

static char *modern_build_field_name(DartCtx *ctx, const char *owner, const char *name) {
	if (R_STR_ISEMPTY (name)) {
		return NULL;
	}
	char *owner_name = owner? strdup (owner): NULL;
	char *field_name = strdup (name);
	dart_obf_apply (ctx, &owner_name);
	dart_obf_apply (ctx, &field_name);
	char *full = R_STR_ISNOTEMPTY (owner_name) && strcmp (owner_name, "::")
		? r_str_newf ("%s.%s", owner_name, field_name)
		: strdup (field_name);
	free (owner_name);
	free (field_name);
	return full;
}

static void modern_ref_resolver_resolve(ModernRefResolver *resolver, const ModernCidCache *cids, ut64 ref, ModernResolvedRef *resolved) {
	if (!resolved) {
		return;
	}
	memset (resolved, 0, sizeof (*resolved));
	resolved->cid = -1;
	resolved->code_index = UT64_MAX;
	if (!resolver || !ref) {
		resolved->kind = "null";
		return;
	}
	if (ref >= resolver->refs_count) {
		resolved->kind = "out_of_range";
		return;
	}
	const ModernClusterMeta *meta = modern_resolver_cluster_for_ref (resolver, ref);
	if (!meta) {
		resolved->kind = ref <= resolver->num_base_objects? "base_object": "unknown_ref";
		return;
	}
	resolved->kind = modern_ref_kind_for_meta (cids, meta);
	resolved->cid = meta->cid;
	if (!strcmp (resolved->kind, "string")) {
		if (R_STR_ISNOTEMPTY (resolver->strings_by_ref[ref])) {
			resolved->name = strdup (resolver->strings_by_ref[ref]);
		}
		return;
	}
	if (!strcmp (resolved->kind, "class")) {
		ut64 name_ref = resolver->class_name_ref[ref];
		if (name_ref < resolver->refs_count && R_STR_ISNOTEMPTY (resolver->strings_by_ref[name_ref])) {
			resolved->name = strdup (resolver->strings_by_ref[name_ref]);
		}
		return;
	}
	if (!strcmp (resolved->kind, "code")) {
		// Instruction-table code indices follow the main Code allocation order.
		// Deferred objects have no instructions in this loading unit's table.
		ut64 index = ref - meta->start_ref;
		if (index < meta->main_count) {
			resolved->code_index = index;
		}
		return;
	}
	const ModernRefNameMap names = {
		.strings_by_ref = resolver->strings_by_ref,
		.class_name_ref = resolver->class_name_ref,
		.library_name_ref = resolver->library_name_ref,
		.patch_wrapped_ref = resolver->patch_wrapped_ref,
		.function_name_ref = resolver->function_name_ref,
		.refs_count = resolver->refs_count,
};
	if (!strcmp (resolved->kind, "function")) {
		ut64 name_ref = resolver->function_name_ref[ref];
		const char *method_name = name_ref < resolver->refs_count? resolver->strings_by_ref[name_ref]: NULL;
		const char *owner_name = modern_resolve_ref_name (&names, resolver->function_owner_ref[ref], 0);
		resolved->name = modern_build_full_name (resolver->ctx, owner_name, method_name);
		resolved->code_index = resolver->function_code_index[ref];
		return;
	}
	if (!strcmp (resolved->kind, "field")) {
		ut64 name_ref = resolver->field_name_ref[ref];
		const char *field_name = name_ref < resolver->refs_count? resolver->strings_by_ref[name_ref]: NULL;
		const char *owner_name = modern_resolve_ref_name (&names, resolver->field_owner_ref[ref], 0);
		resolved->name = modern_build_field_name (resolver->ctx, owner_name, field_name);
		return;
	}
	if (!strcmp (resolved->kind, "library")) {
		ut64 name_ref = resolver->library_name_ref[ref];
		if (name_ref < resolver->refs_count && R_STR_ISNOTEMPTY (resolver->strings_by_ref[name_ref])) {
			resolved->name = strdup (resolver->strings_by_ref[name_ref]);
		}
	}
}

static void modern_resolve_pool_entry(ModernRefResolver *resolver, const ModernCidCache *cids, ut8 type, ut8 behavior, ut64 ref, ModernResolvedRef *resolved) {
	if (!resolved) {
		return;
	}
	memset (resolved, 0, sizeof (*resolved));
	resolved->cid = -1;
	resolved->code_index = UT64_MAX;
	if (behavior != 0) {
		resolved->kind = modern_pool_entry_behavior_name (behavior);
		return;
	}
	if (type == 0) {
		resolved->kind = "immediate";
		return;
	}
	if (type == 2) {
		resolved->kind = "native_function";
		return;
	}
	if (type == 1) {
		modern_ref_resolver_resolve (resolver, cids, ref, resolved);
		return;
	}
	resolved->kind = modern_pool_entry_type_name (type);
}

static void modern_emit_resolved_json(PJ *pj, const ModernResolvedRef *resolved) {
	if (!pj || !resolved || R_STR_ISEMPTY (resolved->kind)) {
		return;
	}
	pj_ks (pj, "resolved_kind", resolved->kind);
	if (R_STR_ISNOTEMPTY (resolved->name)) {
		pj_ks (pj, "resolved_name", resolved->name);
	}
	if (resolved->cid >= 0) {
		pj_ki (pj, "resolved_cid", resolved->cid);
	}
	if (resolved->code_index != UT64_MAX) {
		pj_kn (pj, "resolved_code_index", resolved->code_index);
	}
}

static void modern_emit_resolved_text(RStrBuf *sb, const ModernResolvedRef *resolved) {
	if (!sb || !resolved || R_STR_ISEMPTY (resolved->kind)) {
		return;
	}
	r_strbuf_appendf (sb, " resolved_kind=%s", resolved->kind);
	if (resolved->cid >= 0) {
		r_strbuf_appendf (sb, " resolved_cid=%d", resolved->cid);
	}
	if (resolved->code_index != UT64_MAX) {
		r_strbuf_appendf (sb, " code_index=%" PRIu64, (uint64_t)resolved->code_index);
	}
	if (R_STR_ISNOTEMPTY (resolved->name)) {
		char *escaped = r_str_escape_utf8 (resolved->name, false, true);
		r_strbuf_appendf (sb, " resolved_name=\"%s\"", escaped);
		free (escaped);
	}
}

static void modern_emit_pool_entry_json(const ModernEmitCtx *emit, const ModernPoolEntry *entry) {
	DartCtx *ctx = emit->ctx;
	PJ *pj = emit->pj;
	pj_o (pj);
	pj_kn (pj, "index", entry->index);
	pj_kn (pj, "pool_offset", modern_pool_entry_pool_offset (ctx, entry->index));
	pj_kn (pj, "pp_offset", modern_pool_entry_pp_offset (ctx, entry->index));
	pj_kn (pj, "stream_offset", entry->stream_offset);
	pj_kn (pj, "value_offset", entry->value_offset);
	pj_ki (pj, "bits", entry->bits);
	pj_ks (pj, "type", modern_pool_entry_type_name (entry->type));
	pj_ks (pj, "patch", modern_pool_entry_patch_name (entry->patch));
	pj_ks (pj, "behavior", modern_pool_entry_behavior_name (entry->behavior));
	if (entry->behavior == 0 && entry->type == 1) {
		pj_kn (pj, "ref", entry->ref);
	} else if (entry->behavior == 0 && entry->type == 0) {
		pj_kn (pj, "raw", entry->raw);
	}
	modern_emit_resolved_json (pj, &entry->resolved);
	pj_end (pj);
}

static void modern_emit_pool_entry_text(const ModernEmitCtx *emit, const ModernPoolEntry *entry) {
	DartCtx *ctx = emit->ctx;
	RStrBuf *sb = emit->sb;
	r_strbuf_appendf (sb,
		"      [%" PRIu64 "] pool_off=0x%" PFMT64x " pp_off=0x%" PFMT64x " bits=0x%02x type=%s patch=%s behavior=%s stream=0x%" PFMT64x,
		(uint64_t)entry->index,
		(ut64)modern_pool_entry_pool_offset (ctx, entry->index),
		(ut64)modern_pool_entry_pp_offset (ctx, entry->index),
		(unsigned int)entry->bits,
		modern_pool_entry_type_name (entry->type),
		modern_pool_entry_patch_name (entry->patch),
		modern_pool_entry_behavior_name (entry->behavior),
		(ut64)entry->stream_offset);
	if (entry->behavior == 0 && entry->type == 1) {
		r_strbuf_appendf (sb, " value=0x%" PFMT64x " ref=%" PRIu64, (ut64)entry->value_offset, (uint64_t)entry->ref);
	} else if (entry->behavior == 0 && entry->type == 0) {
		r_strbuf_appendf (sb, " value=0x%" PFMT64x " raw=0x%" PFMT64x, (ut64)entry->value_offset, (ut64)entry->raw);
	}
	modern_emit_resolved_text (sb, &entry->resolved);
	r_strbuf_append (sb, "\n");
}

static void modern_emit_pool_entry_r2(const ModernEmitCtx *emit, const ModernPoolEntry *entry) {
	DartCtx *ctx = emit->ctx;
	RStrBuf *sb = emit->sb;
	const char *scope = emit->r2_scope;
	r_strbuf_appendf (sb, "'f dart.%s.cluster.%" PRIu64 ".pool.%" PRIu64 ".entry.%" PRIu64 ".bits = 0x%02x\n", scope, (uint64_t)emit->cluster_index, (uint64_t)emit->pool_index, (uint64_t)entry->index, (unsigned int)entry->bits);
	r_strbuf_appendf (sb, "'f dart.%s.cluster.%" PRIu64 ".pool.%" PRIu64 ".entry.%" PRIu64 ".pp_off = 0x%" PFMT64x "\n", scope, (uint64_t)emit->cluster_index, (uint64_t)emit->pool_index, (uint64_t)entry->index, (ut64)modern_pool_entry_pp_offset (ctx, entry->index));
	r_strbuf_appendf (sb, "'f dart.%s.cluster.%" PRIu64 ".pool.%" PRIu64 ".entry.%" PRIu64 ".stream = 0x%" PFMT64x "\n", scope, (uint64_t)emit->cluster_index, (uint64_t)emit->pool_index, (uint64_t)entry->index, (ut64)entry->stream_offset);
	r_strbuf_appendf (sb,
		"'@0x%" PFMT64x "'CC Dart %s ObjectPool ref=%" PRIu64 " entry=%" PRIu64 " pool_off=0x%" PFMT64x " pp_off=0x%" PFMT64x " type=%s patch=%s behavior=%s",
		(ut64)entry->stream_offset,
		scope,
		(uint64_t)emit->pool_ref,
		(uint64_t)entry->index,
		(ut64)modern_pool_entry_pool_offset (ctx, entry->index),
		(ut64)modern_pool_entry_pp_offset (ctx, entry->index),
		modern_pool_entry_type_name (entry->type),
		modern_pool_entry_patch_name (entry->patch),
		modern_pool_entry_behavior_name (entry->behavior));
	if (entry->behavior == 0 && entry->type == 1) {
		r_strbuf_appendf (sb, " value=0x%" PFMT64x " target_ref=%" PRIu64, (ut64)entry->value_offset, (uint64_t)entry->ref);
	} else if (entry->behavior == 0 && entry->type == 0) {
		r_strbuf_appendf (sb, " value=0x%" PFMT64x " raw=0x%" PFMT64x, (ut64)entry->value_offset, (ut64)entry->raw);
	}
	modern_emit_resolved_text (sb, &entry->resolved);
	r_strbuf_append (sb, "\n");
}

static bool modern_emit_object_pool_details(ModernEmitCtx *emit, const ModernClusterMeta *meta) {
	DartCtx *ctx = emit->ctx;
	RStrBuf *sb = emit->sb;
	PJ *pj = emit->pj;
	const char *r2_scope = emit->r2_scope;
	const int limit = emit->limit;
	if (!ctx || !meta || meta->fill_kind != MODERN_FILL_OBJECT_POOL || !meta->fill_parsed || !meta->fill_ok || meta->fill_offset >= meta->fill_end) {
		return false;
	}
	ModernRefResolver resolver = { 0 };
	bool have_resolver = modern_ref_resolver_init (&resolver, ctx, emit->all_meta, emit->num_clusters, emit->num_base_objects);
	ClusterStream s = {
		.ctx = ctx,
		.cursor = meta->fill_offset,
		.end = meta->fill_end,
};
	const ModernCidCache cids = modern_cid_cache_init (ctx->layout);
	bool ok = true;
	if (pj) {
		pj_ka (pj, "object_pools");
	}
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 pool_ref = meta->start_ref + i;
		ut64 pool_stream = s.cursor;
		ut64 length = 0;
		if (!cs_read_unsigned (&s, &length)) {
			ok = false;
			break;
		}
		ut64 emit_count = length;
		if (limit > 0 && (ut64)limit < emit_count) {
			emit_count = (ut64)limit;
		}
		if (pj) {
			pj_o (pj);
			pj_kn (pj, "ref", pool_ref);
			pj_kn (pj, "index", i);
			pj_kn (pj, "length", length);
			pj_kn (pj, "stream_offset", pool_stream);
			pj_ka (pj, "entries");
		} else if (sb && r2_scope) {
			r_strbuf_appendf (sb, "'f dart.%s.cluster.%" PRIu64 ".pool.%" PRIu64 ".length = %" PRIu64 "\n", r2_scope, (uint64_t)emit->cluster_index, (uint64_t)i, (uint64_t)length);
			r_strbuf_appendf (sb, "'@0x%" PFMT64x "'CC Dart %s ObjectPool ref=%" PRIu64 " length=%" PRIu64 "\n", (ut64)pool_stream, r2_scope, (uint64_t)pool_ref, (uint64_t)length);
		} else if (sb) {
			r_strbuf_appendf (sb, "    object_pool ref=%" PRIu64 " index=%" PRIu64 " length=%" PRIu64 " stream=0x%" PFMT64x "\n", (uint64_t)pool_ref, (uint64_t)i, (uint64_t)length, (ut64)pool_stream);
		}
		emit->pool_index = i;
		emit->pool_ref = pool_ref;
		for (ut64 j = 0; j < length; j++) {
			ModernPoolEntry entry;
			if (!modern_read_pool_entry (&s, ctx, j, &entry)) {
				ok = false;
				break;
			}
			if (j >= emit_count) {
				continue;
			}
			modern_resolve_pool_entry (have_resolver? &resolver: NULL, &cids, entry.type, entry.behavior, entry.ref, &entry.resolved);
			if (pj) {
				modern_emit_pool_entry_json (emit, &entry);
			} else if (sb && r2_scope) {
				modern_emit_pool_entry_r2 (emit, &entry);
			} else if (sb) {
				modern_emit_pool_entry_text (emit, &entry);
			}
			modern_resolved_ref_fini (&entry.resolved);
		}
		if (pj) {
			pj_end (pj);
			if (emit_count < length) {
				pj_kn (pj, "entries_omitted", length - emit_count);
			}
			pj_kb (pj, "decode_ok", ok);
			pj_end (pj);
		} else if (sb && !r2_scope && emit_count < length) {
			r_strbuf_appendf (sb, "      ... %" PRIu64 " object pool entries omitted by -l\n", (uint64_t) (length - emit_count));
		} else if (sb && r2_scope && emit_count < length) {
			r_strbuf_appendf (sb, "'# dart.%s.cluster.%" PRIu64 ".pool.%" PRIu64 ".entries.omitted=%" PRIu64 " by -l\n", r2_scope, (uint64_t)emit->cluster_index, (uint64_t)i, (uint64_t) (length - emit_count));
		}
	}
	if (pj) {
		pj_end (pj);
	}
	modern_ref_resolver_fini (&resolver);
	if (!ok && sb) {
		if (r2_scope) {
			r_strbuf_appendf (sb, "'# Dart %s ObjectPool decode failed near 0x%" PFMT64x "\n", r2_scope, (ut64)s.cursor);
		} else {
			r_strbuf_appendf (sb, "    object_pool_decode: failed near 0x%" PFMT64x "\n", (ut64)s.cursor);
		}
	}
	return ok && s.cursor == meta->fill_end;
}

static const char *modern_object_pool_decode_status(const ModernClusterMeta *meta) {
	if (!meta || meta->alloc_kind != MODERN_ALLOC_OBJECT_POOL) {
		return NULL;
	}
	if (!meta->fill_parsed) {
		return "fill_not_parsed";
	}
	if (!meta->fill_ok) {
		return "fill_failed";
	}
	if (meta->fill_kind != MODERN_FILL_OBJECT_POOL) {
		return "not_object_pool_fill";
	}
	if (!meta->fill_offset || meta->fill_offset >= meta->fill_end) {
		return "empty_fill_range";
	}
	return "decoded";
}

static void modern_emit_object_pool_text_status(RStrBuf *sb, const ModernClusterMeta *meta) {
	const char *status = modern_object_pool_decode_status (meta);
	if (status && strcmp (status, "decoded")) {
		r_strbuf_appendf (sb, "    object_pool_decode: %s\n", status);
	}
}

static void modern_emit_object_pool_r2_status(RStrBuf *sb, const char *scope, ut64 cluster_index, const ModernClusterMeta *meta) {
	const char *status = modern_object_pool_decode_status (meta);
	if (status && strcmp (status, "decoded")) {
		r_strbuf_appendf (sb, "'# dart.%s.cluster.%" PRIu64 ".object_pool_decode=%s\n", scope, (uint64_t)cluster_index, status);
	}
}

static void modern_emit_cluster_json(ModernEmitCtx *emit, const ModernClusterMeta *meta) {
	PJ *pj = emit->pj;
	const ut64 index = emit->cluster_index;
	pj_o (pj);
	pj_kn (pj, "index", index);
	pj_kn (pj, "cid", meta->cid);
	pj_ks (pj, "alloc", modern_alloc_kind_name (meta->alloc_kind));
	pj_ks (pj, "fill", modern_fill_kind_name (meta->fill_kind));
	pj_kb (pj, "canonical", meta->is_canonical);
	pj_kb (pj, "immutable", meta->is_immutable);
	pj_kn (pj, "count", meta->count);
	pj_kn (pj, "ref_start", meta->start_ref);
	pj_kn (pj, "ref_end", meta->start_ref + meta->count);
	pj_kn (pj, "tag_offset", meta->tag_offset);
	pj_kn (pj, "alloc_offset", meta->alloc_offset);
	pj_kn (pj, "alloc_end", meta->alloc_end);
	pj_kn (pj, "fill_offset", meta->fill_offset);
	pj_kn (pj, "fill_end", meta->fill_end);
	pj_ks (pj, "fill_status", meta->fill_parsed? (meta->fill_ok? "ok": "failed"): "not_parsed");
	if (meta->main_count) {
		pj_kn (pj, "main_count", meta->main_count);
	}
	if (meta->discarded_count) {
		pj_kn (pj, "discarded_count", meta->discarded_count);
	}
	if (meta->next_field_offset_words) {
		pj_ki (pj, "next_field_offset_words", meta->next_field_offset_words);
	}
	if (meta->alloc_items_count) {
		pj_k (pj, "items");
		pj_o (pj);
		pj_kn (pj, "count", meta->alloc_items_count);
		pj_kn (pj, "first", meta->alloc_items_first);
		pj_kn (pj, "min", meta->alloc_items_min);
		pj_kn (pj, "max", meta->alloc_items_max);
		pj_kn (pj, "total", meta->alloc_items_total);
		pj_end (pj);
	}
	if (emit->detail >= 3) {
		const char *status = modern_object_pool_decode_status (meta);
		if (status) {
			pj_ks (pj, "object_pool_decode", status);
		}
		if (status && !strcmp (status, "decoded")) {
			(void)modern_emit_object_pool_details (emit, meta);
		}
	}
	pj_end (pj);
}

static void modern_emit_cluster_text(ModernEmitCtx *emit, const ModernClusterMeta *meta) {
	RStrBuf *sb = emit->sb;
	const ut64 index = emit->cluster_index;
	r_strbuf_appendf (sb,
		"  %" PRIu64 " cid=%d alloc=%s fill=%s count=%" PRIu64 " refs=%" PRIu64 "..%" PRIu64 " flags=%s%s alloc=0x%" PFMT64x "..0x%" PFMT64x " fill=0x%" PFMT64x "..0x%" PFMT64x,
		(uint64_t)index,
		meta->cid,
		modern_alloc_kind_name (meta->alloc_kind),
		modern_fill_kind_name (meta->fill_kind),
		(uint64_t)meta->count,
		(uint64_t)meta->start_ref,
		(uint64_t) (meta->start_ref + meta->count),
		meta->is_canonical? "canonical": "-",
		meta->is_immutable? ",immutable": "",
		(ut64)meta->alloc_offset,
		(ut64)meta->alloc_end,
		(ut64)meta->fill_offset,
		(ut64)meta->fill_end);
	r_strbuf_appendf (sb, " fill_status=%s", meta->fill_parsed? (meta->fill_ok? "ok": "failed"): "not_parsed");
	if (meta->main_count) {
		r_strbuf_appendf (sb, " main=%" PRIu64, (uint64_t)meta->main_count);
	}
	if (meta->discarded_count) {
		r_strbuf_appendf (sb, " discarded=%" PRIu64, (uint64_t)meta->discarded_count);
	}
	if (meta->next_field_offset_words) {
		r_strbuf_appendf (sb, " next_field_words=%d", meta->next_field_offset_words);
	}
	if (meta->alloc_items_count) {
		r_strbuf_appendf (sb,
			" items=count:%" PRIu64 ",first:%" PRIu64 ",min:%" PRIu64 ",max:%" PRIu64 ",total:%" PRIu64,
			(uint64_t)meta->alloc_items_count,
			(uint64_t)meta->alloc_items_first,
			(uint64_t)meta->alloc_items_min,
			(uint64_t)meta->alloc_items_max,
			(uint64_t)meta->alloc_items_total);
	}
	r_strbuf_append (sb, "\n");
	if (emit->detail >= 3) {
		const char *status = modern_object_pool_decode_status (meta);
		if (status && !strcmp (status, "decoded")) {
			(void)modern_emit_object_pool_details (emit, meta);
		} else {
			modern_emit_object_pool_text_status (sb, meta);
		}
	}
}

static void modern_emit_cluster_r2(ModernEmitCtx *emit, const ModernClusterMeta *meta) {
	RStrBuf *sb = emit->sb;
	const char *scope = emit->r2_scope;
	const ut64 index = emit->cluster_index;
	const char *status = meta->fill_parsed? (meta->fill_ok? "ok": "failed"): "not_parsed";
	ut64 alloc_size = meta->alloc_end > meta->alloc_offset? meta->alloc_end - meta->alloc_offset: 0;
	ut64 fill_size = meta->fill_end > meta->fill_offset? meta->fill_end - meta->fill_offset: 0;
	r_strbuf_appendf (sb, "'f dart.%s.cluster.%" PRIu64 ".tag = 0x%" PFMT64x "\n", scope, (uint64_t)index, (ut64)meta->tag_offset);
	if (alloc_size > 0) {
		r_strbuf_appendf (sb, "'f dart.%s.cluster.%" PRIu64 ".alloc 0x%" PFMT64x " @ 0x%" PFMT64x "\n", scope, (uint64_t)index, (ut64)alloc_size, (ut64)meta->alloc_offset);
	}
	if (fill_size > 0) {
		r_strbuf_appendf (sb, "'f dart.%s.cluster.%" PRIu64 ".fill 0x%" PFMT64x " @ 0x%" PFMT64x "\n", scope, (uint64_t)index, (ut64)fill_size, (ut64)meta->fill_offset);
	}
	r_strbuf_appendf (sb,
		"'@0x%" PFMT64x "'CC Dart %s cluster %" PRIu64 " cid=%d alloc=%s fill=%s count=%" PRIu64 " refs=%" PRIu64 "..%" PRIu64 " fill_status=%s\n",
		(ut64)meta->tag_offset,
		scope,
		(uint64_t)index,
		meta->cid,
		modern_alloc_kind_name (meta->alloc_kind),
		modern_fill_kind_name (meta->fill_kind),
		(uint64_t)meta->count,
		(uint64_t)meta->start_ref,
		(uint64_t) (meta->start_ref + meta->count),
		status);
	if (emit->detail >= 3) {
		const char *pool_status = modern_object_pool_decode_status (meta);
		if (pool_status && !strcmp (pool_status, "decoded")) {
			(void)modern_emit_object_pool_details (emit, meta);
		} else {
			modern_emit_object_pool_r2_status (sb, scope, index, meta);
		}
	}
}

#define DART_SYNTHETIC_PP_MAX_SIZE (64ULL << 20)

static ut64 modern_align_up(ut64 value, ut64 align) {
	if (!align) {
		return value;
	}
	return (value + align - 1) & ~ (align - 1);
}

static void modern_write_target_word(ut8 *buf, ut64 off, int word_size, ut64 value) {
	if (word_size == 4) {
		r_write_le32 (buf + off, (ut32)value);
		return;
	}
	r_write_le64 (buf + off, value);
}

static bool modern_vaddr_to_paddr(DartCtx *ctx, ut64 vaddr, ut64 *out) {
	if (out) {
		*out = vaddr;
	}
	if (!ctx || !ctx->core || !ctx->core->io || !out) {
		return false;
	}
	ut64 paddr = r_io_v2p (ctx->core->io, vaddr);
	if (paddr == UT64_MAX) {
		return false;
	}
	*out = paddr;
	return true;
}

static ut64 modern_pp_vaddr_from_paddr(DartCtx *ctx, ut64 paddr, bool has_paddr) {
	if (!has_paddr || !ctx || !ctx->core || !ctx->core->bin) {
		return paddr;
	}
	ut64 baddr = r_bin_get_baddr (ctx->core->bin);
	return baddr <= UT64_MAX - paddr? baddr + paddr: paddr;
}

static bool modern_skip_pool_payload_for_pp(ClusterStream *s) {
	ut64 length = 0;
	if (!cs_read_unsigned (s, &length)) {
		return false;
	}
	for (ut64 j = 0; j < length; j++) {
		ModernPoolEntry entry;
		if (!modern_read_pool_entry (s, s->ctx, j, &entry)) {
			return false;
		}
	}
	return true;
}

static bool modern_build_pp_image_from_pool(const ModernEmitCtx *emit, const ModernClusterMeta *meta, ut64 pool_stream, DartPpInfo *out) {
	DartCtx *ctx = emit? emit->ctx: NULL;
	if (!ctx || !meta || !out || meta->fill_offset >= meta->fill_end) {
		return false;
	}
	ClusterStream s = {
		.ctx = ctx,
		.cursor = pool_stream,
		.end = meta->fill_end,
};
	ut64 length = 0;
	if (!cs_read_unsigned (&s, &length) || length == 0) {
		return false;
	}
	int word_size = modern_target_word_size (ctx);
	ut64 entries_offset = (ut64)word_size * 2;
	ut64 word_size64 = (ut64)word_size;
	if (length > DART_SYNTHETIC_PP_MAX_SIZE / word_size64) {
		return false;
	}
	ut64 entries_size = length * word_size64;
	ut64 entry_bits_offset = entries_offset + entries_size;
	if (entry_bits_offset < entries_offset || entry_bits_offset > DART_SYNTHETIC_PP_MAX_SIZE || length > DART_SYNTHETIC_PP_MAX_SIZE - entry_bits_offset) {
		return false;
	}
	ut64 image_size = modern_align_up (entry_bits_offset + length, (ut64)word_size);
	if (image_size == 0 || image_size > DART_SYNTHETIC_PP_MAX_SIZE || image_size < entry_bits_offset) {
		return false;
	}
	ut8 *image = (ut8 *)calloc ((size_t)image_size, 1);
	if (!image) {
		return false;
	}
	modern_write_target_word (image, (ut64)word_size, word_size, length);
	for (ut64 j = 0; j < length; j++) {
		ModernPoolEntry entry;
		if (!modern_read_pool_entry (&s, ctx, j, &entry)) {
			free (image);
			return false;
		}
		ut64 value = 0;
		if (entry.behavior == 0 && entry.type == 0) {
			value = entry.raw;
		}
		modern_write_target_word (image, entries_offset + (j *(ut64)word_size), word_size, value);
		image[entry_bits_offset + j] = entry.bits;
	}
	ut64 paddr = pool_stream;
	bool has_paddr = modern_vaddr_to_paddr (ctx, pool_stream, &paddr);
	ut64 vaddr = modern_pp_vaddr_from_paddr (ctx, paddr, has_paddr);
	memset (out, 0, sizeof (*out));
	out->base = vaddr;
	out->vaddr = vaddr;
	out->paddr = paddr;
	out->size = image_size;
	out->source_vaddr = pool_stream;
	out->source_paddr = out->paddr;
	out->cluster_index = emit->cluster_index;
	out->pool_ref = emit->pool_ref;
	out->pool_index = emit->pool_index;
	out->length = length;
	out->entries_offset = entries_offset;
	out->entry_bits_offset = entry_bits_offset;
	out->word_size = word_size;
	out->image = image;
	return true;
}

static void modern_cluster_meta_free(ModernClusterMeta *meta, ut64 num_clusters) {
	if (!meta) {
		return;
	}
	for (ut64 i = 0; i < num_clusters; i++) {
		free (meta[i].discarded_codes);
		free (meta[i].alloc_items);
	}
	free (meta);
}

static ModernClusterMeta *modern_parse_cluster_meta(DartCtx *ctx, ut64 cluster_start, ut64 cluster_end, ut64 num_clusters, ut64 num_base_objects) {
	if (!ctx || !ctx->layout || cluster_start >= cluster_end || num_clusters == 0 || num_clusters > 100000) {
		return NULL;
	}
	ModernClusterMeta *meta = (ModernClusterMeta *)calloc ((size_t)num_clusters, sizeof (ModernClusterMeta));
	if (!meta) {
		return NULL;
	}
	ClusterStream s = {
		.ctx = ctx,
		.cursor = cluster_start,
		.end = cluster_end,
};
	ModernWalk w;
	modern_walk_init (&w, ctx, "cluster summary", meta, num_clusters, num_base_objects + 1);
	w.keep_partial_fill = true;
	if (!modern_walk_run (&w, &s)) {
		modern_cluster_meta_free (meta, num_clusters);
		return NULL;
	}
	return meta;
}

bool modern_probe_snapshot(const ModernReq *req, ut64 num_objects, ut64 *semantic_score) {
	DartCtx *ctx = req? req->ctx: NULL;
	if (semantic_score) {
		*semantic_score = 0;
	}
	if (!ctx || !ctx->layout || !req->num_clusters || num_objects < req->num_base_objects) {
		return false;
	}
	ModernClusterMeta *meta = modern_parse_cluster_meta (ctx, req->cluster_start, req->cluster_end, req->num_clusters, req->num_base_objects);
	if (!meta) {
		return false;
	}
	bool valid = true;
	ut64 next_ref = req->num_base_objects + 1;
	ut64 score = 0;
	const int class_cid = dart_cid_get (ctx->layout, DART_CID_CLASS);
	const int function_cid = dart_cid_get (ctx->layout, DART_CID_FUNCTION);
	const int library_cid = dart_cid_get (ctx->layout, DART_CID_LIBRARY);
	for (ut64 i = 0; i < req->num_clusters; i++) {
		const ModernClusterMeta *m = &meta[i];
		if (m->start_ref != next_ref || m->count > UT64_MAX - next_ref || !m->fill_parsed || !m->fill_ok ||
			m->alloc_offset > m->alloc_end || m->fill_offset > m->fill_end || m->fill_end > req->cluster_end) {
			valid = false;
			break;
		}
		next_ref += m->count;
		if (m->cid == function_cid) {
			score += m->count * 4;
		} else if (m->cid == class_cid || m->cid == library_cid) {
			score += m->count;
		}
	}
	if (valid) {
		valid = num_objects < UT64_MAX && next_ref == num_objects + 1;
	}
	if (valid && semantic_score) {
		*semantic_score = score;
	}
	modern_cluster_meta_free (meta, req->num_clusters);
	return valid;
}

#define MODERN_VALUE_MAX_CHILDREN 128
#define MODERN_VALUE_MAX_DEPTH 4

typedef struct {
	ut64 index;
	ut64 ref;
	ut64 unboxed;
	bool is_unboxed;
} ModernValueEdge;

typedef struct {
	bool loaded;
	bool complete;
	bool edges_truncated;
	bool has_type_arguments;
	bool has_scalar;
	bool has_shape;
	ut64 ref;
	ut64 count;
	ut64 type_arguments_ref;
	ut64 scalar;
	ut64 shape;
	int cid;
	const char *kind;
	char *name;
	ModernValueEdge *edges;
	ut64 edge_count;
} ModernValueNode;

struct modern_value_graph_t {
	DartCtx *ctx;
	ModernClusterMeta *meta;
	ModernRefResolver resolver;
	ModernCidCache cids;
	ModernValueNode **nodes;
	ut64 num_clusters;
	ut64 valid_refs_count;
	ut64 root_ref;
};

static const char *modern_value_kind(const ModernValueGraph *graph, const ModernClusterMeta *meta) {
	if (!meta) {
		return "base_object";
	}
	const ModernCidCache *cids = &graph->cids;
	if (modern_is_string_cid (cids, meta->cid)) {
		return "string";
	}
	if (modern_is_array_cid (cids, meta->cid)) {
		return "array";
	}
	if (modern_cid_eq (meta->cid, cids->map) || modern_cid_eq (meta->cid, cids->const_map)) {
		return "map";
	}
	if (modern_cid_eq (meta->cid, cids->set) || modern_cid_eq (meta->cid, cids->const_set)) {
		return "set";
	}
	if (modern_cid_eq (meta->cid, cids->mint)) {
		return "mint";
	}
	if (meta->fill_kind == MODERN_FILL_INSTANCE) {
		return "instance";
	}
	return modern_ref_kind_for_meta (cids, meta);
}

static char *modern_value_class_name(const ModernValueGraph *graph, int cid) {
	const ModernRefResolver *resolver = &graph->resolver;
	for (ut64 ref = 1; ref < resolver->refs_count; ref++) {
		if ((int)resolver->class_id_by_ref[ref] != cid) {
			continue;
		}
		ut64 name_ref = resolver->class_name_ref[ref];
		if (name_ref < resolver->refs_count && resolver->strings_by_ref[name_ref]) {
			return strdup (resolver->strings_by_ref[name_ref]);
		}
	}
	return NULL;
}

static bool modern_value_edges_alloc(ModernValueNode *node, ut64 count) {
	node->count = count;
	node->edge_count = R_MIN (count, (ut64)MODERN_VALUE_MAX_CHILDREN);
	node->edges_truncated = node->edge_count < count;
	if (!node->edge_count) {
		return true;
	}
	node->edges = (ModernValueEdge *)calloc ((size_t)node->edge_count, sizeof (ModernValueEdge));
	return node->edges != NULL;
}

static bool modern_value_read_array(ModernValueGraph *graph, ModernValueNode *node, const ModernClusterMeta *meta) {
	ClusterStream s = {
		.ctx = graph->ctx,
		.cursor = meta->fill_offset,
		.end = meta->fill_end,
};
	const ut64 target = node->ref - meta->start_ref;
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 length = 0;
		ut64 type_args = 0;
		if (!cs_read_unsigned (&s, &length) || !cs_read_ref_id (&s, &type_args)) {
			return false;
		}
		if (i == target) {
			node->has_type_arguments = true;
			node->type_arguments_ref = type_args;
			if (!modern_value_edges_alloc (node, length)) {
				return false;
			}
		}
		for (ut64 j = 0; j < length; j++) {
			ut64 ref = 0;
			if (!cs_read_ref_id (&s, &ref)) {
				return false;
			}
			if (i == target && j < node->edge_count) {
				node->edges[j].index = j;
				node->edges[j].ref = ref;
			}
		}
		if (i == target) {
			return true;
		}
	}
	return false;
}

static bool modern_value_read_record(ModernValueGraph *graph, ModernValueNode *node, const ModernClusterMeta *meta) {
	ClusterStream s = {
		.ctx = graph->ctx,
		.cursor = meta->fill_offset,
		.end = meta->fill_end,
};
	const ut64 target = node->ref - meta->start_ref;
	for (ut64 i = 0; i < meta->count; i++) {
		ut64 shape = 0;
		if (!cs_read_unsigned (&s, &shape)) {
			return false;
		}
		const ut64 fields = shape & 0xffffULL;
		if (!meta->alloc_items || fields != meta->alloc_items[i]) {
			return false;
		}
		if (i == target) {
			node->has_shape = true;
			node->shape = shape;
			if (!modern_value_edges_alloc (node, fields)) {
				return false;
			}
		}
		for (ut64 j = 0; j < fields; j++) {
			ut64 ref = 0;
			if (!cs_read_ref_id (&s, &ref)) {
				return false;
			}
			if (i == target && j < node->edge_count) {
				node->edges[j].index = j;
				node->edges[j].ref = ref;
			}
		}
		if (i == target) {
			return true;
		}
	}
	return false;
}

static bool modern_value_read_refs(ModernValueGraph *graph, ModernValueNode *node, const ModernClusterMeta *meta) {
	const ModernFillSpec spec = modern_get_fill_spec (&graph->cids, meta->cid);
	ClusterStream s = {
		.ctx = graph->ctx,
		.cursor = meta->fill_offset,
		.end = meta->fill_end,
};
	const ut64 target = node->ref - meta->start_ref;
	for (ut64 i = 0; i < meta->count; i++) {
		if (i == target && !modern_value_edges_alloc (node, (ut64)spec.num_refs)) {
			return false;
		}
		for (int j = 0; j < spec.num_refs; j++) {
			ut64 ref = 0;
			if (!cs_read_ref_id (&s, &ref)) {
				return false;
			}
			if (i == target && (ut64)j < node->edge_count) {
				node->edges[j].index = (ut64)j;
				node->edges[j].ref = ref;
			}
		}
		for (int j = 0; j < spec.scalar_count; j++) {
			if (!modern_skip_scalar (&s, spec.scalars[j])) {
				return false;
			}
		}
		if (i == target) {
			return true;
		}
	}
	return false;
}

static bool modern_value_read_instance(ModernValueGraph *graph, ModernValueNode *node, const ModernClusterMeta *meta) {
	ClusterStream s = {
		.ctx = graph->ctx,
		.cursor = meta->fill_offset,
		.end = meta->fill_end,
};
	ut64 bitmap = 0;
	if (!cs_read_unsigned (&s, &bitmap)) {
		return false;
	}
	const int word_size = graph->ctx->compressed_word_size? graph->ctx->compressed_word_size: 4;
	const int header_words = 8 / word_size;
	const int num_fields = R_MAX (meta->next_field_offset_words - header_words, 0);
	if (!modern_value_edges_alloc (node, (ut64)num_fields)) {
		return false;
	}
	const ut64 target = node->ref - meta->start_ref;
	for (ut64 i = 0; i < meta->count; i++) {
		for (int j = 0; j < num_fields; j++) {
			const int field_word = header_words + j;
			const bool unboxed = ((bitmap >> field_word) & 1ULL) != 0;
			if (unboxed) {
				ut32 low = 0;
				ut32 high = 0;
				if (!cs_read_tagged32 (&s, &low) || !cs_read_tagged32 (&s, &high)) {
					return false;
				}
				if (i == target && (ut64)j < node->edge_count) {
					node->edges[j].index = (ut64)j;
					node->edges[j].is_unboxed = true;
					node->edges[j].unboxed = (ut64)low | ((ut64)high << 32);
				}
			} else {
				ut64 ref = 0;
				if (!cs_read_ref_id (&s, &ref)) {
					return false;
				}
				if (i == target && (ut64)j < node->edge_count) {
					node->edges[j].index = (ut64)j;
					node->edges[j].ref = ref;
				}
			}
		}
		if (i == target) {
			return true;
		}
	}
	return false;
}

static bool modern_value_read_mint(ModernValueGraph *graph, ModernValueNode *node, const ModernClusterMeta *meta) {
	ClusterStream s = {
		.ctx = graph->ctx,
		.cursor = meta->alloc_offset,
		.end = meta->alloc_end,
};
	ut64 count = 0;
	if (!cs_read_unsigned (&s, &count)) {
		return false;
	}
	const ut64 target = node->ref - meta->start_ref;
	for (ut64 i = 0; i < count; i++) {
		int64_t value = 0;
		if (!cs_read_tagged64 (&s, &value)) {
			return false;
		}
		if (i == target) {
			node->has_scalar = true;
			node->scalar = (ut64)value;
			return true;
		}
	}
	return false;
}

static ModernValueNode *modern_value_graph_node(ModernValueGraph *graph, ut64 ref) {
	if (!graph || ref >= graph->valid_refs_count) {
		return NULL;
	}
	ModernValueNode *node = graph->nodes[ref];
	if (!node) {
		node = R_NEW0 (ModernValueNode);
		node->ref = ref;
		node->cid = -1;
		graph->nodes[ref] = node;
	}
	if (node->loaded) {
		return node;
	}
	node->loaded = true;
	if (!ref) {
		node->kind = "null";
		node->complete = true;
		return node;
	}
	const ModernClusterMeta *meta = modern_resolver_cluster_for_ref (&graph->resolver, ref);
	node->kind = modern_value_kind (graph, meta);
	if (!meta) {
		node->complete = ref <= graph->resolver.num_base_objects;
		return node;
	}
	node->cid = meta->cid;
	if (!strcmp (node->kind, "string")) {
		if (graph->resolver.strings_by_ref[ref]) {
			node->name = strdup (graph->resolver.strings_by_ref[ref]);
			node->complete = true;
		}
		return node;
	}
	if (!strcmp (node->kind, "mint")) {
		node->complete = modern_value_read_mint (graph, node, meta);
		return node;
	}
	if (!strcmp (node->kind, "instance")) {
		node->name = modern_value_class_name (graph, meta->cid);
	} else if (!strcmp (node->kind, "field")) {
		ModernResolvedRef resolved;
		modern_ref_resolver_resolve (&graph->resolver, &graph->cids, ref, &resolved);
		node->name = resolved.name;
	}
	if (meta->fill_kind == MODERN_FILL_NONE) {
		node->complete = true;
		return node;
	}
	if (!meta->fill_parsed || !meta->fill_ok) {
		return node;
	}
	if (!strcmp (node->kind, "array")) {
		node->complete = modern_value_read_array (graph, node, meta);
	} else if (meta->fill_kind == MODERN_FILL_RECORD) {
		node->complete = modern_value_read_record (graph, node, meta);
	} else if (meta->fill_kind == MODERN_FILL_REFS) {
		node->complete = modern_value_read_refs (graph, node, meta);
	} else if (!strcmp (node->kind, "instance")) {
		node->complete = modern_value_read_instance (graph, node, meta);
	} else {
		node->complete = true;
	}
	return node;
}

ModernValueGraph *modern_value_graph_new(const ModernReq *req, ut64 root_ref) {
	DartCtx *ctx = req? req->ctx: NULL;
	if (!ctx || !modern_supported (ctx)) {
		return NULL;
	}
	ModernValueGraph *graph = R_NEW0 (ModernValueGraph);
	graph->ctx = ctx;
	graph->num_clusters = req->num_clusters;
	graph->root_ref = root_ref;
	graph->cids = modern_cid_cache_init (ctx->layout);
	graph->meta = modern_parse_cluster_meta (ctx, req->cluster_start, req->cluster_end, req->num_clusters, req->num_base_objects);
	if (!graph->meta || !modern_ref_resolver_init (&graph->resolver, ctx, graph->meta, req->num_clusters, req->num_base_objects)) {
		modern_value_graph_free (graph);
		return NULL;
	}
	graph->valid_refs_count = req->num_base_objects + 1;
	for (ut64 i = 0; i < req->num_clusters; i++) {
		graph->valid_refs_count = R_MAX (graph->valid_refs_count, graph->meta[i].start_ref + graph->meta[i].count);
	}

	graph->nodes = (ModernValueNode **)calloc ((size_t)graph->resolver.refs_count, sizeof (ModernValueNode *));
	if (!graph->nodes) {
		modern_value_graph_free (graph);
		return NULL;
	}
	return graph;
}

void modern_value_graph_free(ModernValueGraph *graph) {
	if (!graph) {
		return;
	}
	if (graph->nodes) {
		for (ut64 ref = 0; ref < graph->resolver.refs_count; ref++) {
			ModernValueNode *node = graph->nodes[ref];
			if (node) {
				free (node->name);
				free (node->edges);
				free (node);
			}
		}
	}
	free (graph->nodes);
	modern_ref_resolver_fini (&graph->resolver);
	modern_cluster_meta_free (graph->meta, graph->num_clusters);
	free (graph);
}

static const char *modern_value_edge_name(const ModernValueNode *node, ut64 index, char *buf, size_t bufsz) {
	if (!strcmp (node->kind, "map") || !strcmp (node->kind, "set")) {
		static const char *names[] = { "type_arguments", "hash_mask", "data", "used_data", "deleted_keys" };
		if (index < R_ARRAY_SIZE (names)) {
			return names[index];
		}
	}
	const char *prefix = !strcmp (node->kind, "array")? "element": "field";
	snprintf (buf, bufsz, "%s_%" PRIu64, prefix, (uint64_t)index);
	return buf;
}

static bool modern_value_path_contains(const ut64 *path, int path_count, ut64 ref) {
	for (int i = 0; i < path_count; i++) {
		if (path[i] == ref) {
			return true;
		}
	}
	return false;
}

static void modern_value_json_node(PJ *pj, ModernValueGraph *graph, ut64 ref, int depth, ut64 *path, int path_count) {
	pj_o (pj);
	pj_kn (pj, "ref", ref);
	if (ref >= graph->valid_refs_count) {
		pj_ks (pj, "kind", "out_of_range");
		pj_kb (pj, "complete", false);
		pj_end (pj);
		return;
	}
	ModernValueNode *node = modern_value_graph_node (graph, ref);
	pj_ks (pj, "kind", node->kind? node->kind: "unknown");
	pj_kb (pj, "complete", node->complete);
	if (node->cid >= 0) {
		pj_ki (pj, "cid", node->cid);
	}
	if (node->name) {
		pj_ks (pj, !strcmp (node->kind, "string")? "value": "name", node->name);
	}
	if (node->has_scalar) {
		pj_kN (pj, "value", (st64)node->scalar);
	}
	if (node->has_type_arguments) {
		pj_kn (pj, "type_arguments_ref", node->type_arguments_ref);
	}
	if (node->has_shape) {
		pj_kn (pj, "shape", node->shape);
		pj_kn (pj, "field_names_index", node->shape >> 16);
	}
	if (node->count || node->edges || node->has_shape) {
		pj_kn (pj, "length", node->count);
		pj_kb (pj, "values_truncated", node->edges_truncated);
	}
	if (modern_value_path_contains (path, path_count, ref)) {
		pj_kb (pj, "cycle", true);
		pj_end (pj);
		return;
	}
	if (depth >= MODERN_VALUE_MAX_DEPTH && node->edge_count) {
		pj_kb (pj, "depth_truncated", true);
		pj_end (pj);
		return;
	}
	path[path_count++] = ref;
	if (node->edge_count) {
		pj_ka (pj, !strcmp (node->kind, "array")? "elements": "fields");
		for (ut64 i = 0; i < node->edge_count; i++) {
			const ModernValueEdge *edge = &node->edges[i];
			char name[32];
			pj_o (pj);
			pj_kn (pj, "index", edge->index);
			pj_ks (pj, "name", modern_value_edge_name (node, edge->index, name, sizeof (name)));
			if (edge->is_unboxed) {
				pj_ks (pj, "kind", "unboxed");
				pj_kN (pj, "value", (st64)edge->unboxed);
			} else {
				pj_ks (pj, "kind", "ref");
				pj_kn (pj, "ref", edge->ref);
				pj_k (pj, "value");
				modern_value_json_node (pj, graph, edge->ref, depth + 1, path, path_count);
			}
			pj_end (pj);
		}
		pj_end (pj);
	}
	pj_end (pj);
}

void modern_value_graph_json(PJ *pj, ModernValueGraph *graph) {
	if (!pj || !graph) {
		return;
	}
	pj_k (pj, "snapshot");
	ut64 path[MODERN_VALUE_MAX_DEPTH + 2] = { 0 };
	modern_value_json_node (pj, graph, graph->root_ref, 0, path, 0);
}

static void modern_value_text_node(RStrBuf *sb, ModernValueGraph *graph, ut64 ref, int level, int depth, ut64 *path, int path_count) {
	for (int i = 0; i < level; i++) {
		r_strbuf_append (sb, "  ");
	}
	if (ref >= graph->valid_refs_count) {
		r_strbuf_appendf (sb, "ref=%" PRIu64 " out_of_range\n", (uint64_t)ref);
		return;
	}
	ModernValueNode *node = modern_value_graph_node (graph, ref);
	r_strbuf_appendf (sb, "ref=%" PRIu64 " kind=%s", (uint64_t)ref, node->kind? node->kind: "unknown");
	if (node->cid >= 0) {
		r_strbuf_appendf (sb, " cid=%d", node->cid);
	}
	if (node->name) {
		r_strbuf_appendf (sb, " %s=\"%s\"", !strcmp (node->kind, "string")? "value": "name", node->name);
	}
	if (node->has_scalar) {
		r_strbuf_appendf (sb, " value=%" PFMT64d, (st64)node->scalar);
	}
	if (node->has_shape) {
		r_strbuf_appendf (sb, " shape=%" PRIu64 " length=%" PRIu64, (uint64_t)node->shape, (uint64_t)node->count);
	}
	r_strbuf_appendf (sb, " complete=%s\n", r_str_bool (node->complete));
	if (modern_value_path_contains (path, path_count, ref) || depth >= MODERN_VALUE_MAX_DEPTH) {
		return;
	}
	path[path_count++] = ref;
	for (ut64 i = 0; i < node->edge_count; i++) {
		const ModernValueEdge *edge = &node->edges[i];
		for (int j = 0; j <= level; j++) {
			r_strbuf_append (sb, "  ");
		}
		char name[32];
		const char *edge_name = modern_value_edge_name (node, edge->index, name, sizeof (name));
		if (edge->is_unboxed) {
			r_strbuf_appendf (sb, "%s: unboxed=%" PFMT64d "\n", edge_name, (st64)edge->unboxed);
		} else {
			r_strbuf_appendf (sb, "%s:\n", edge_name);
			modern_value_text_node (sb, graph, edge->ref, level + 2, depth + 1, path, path_count);
		}
	}
	if (node->edges_truncated) {
		for (int i = 0; i <= level; i++) {
			r_strbuf_append (sb, "  ");
		}
		r_strbuf_append (sb, "... values truncated\n");
	}
}

void modern_value_graph_text(RStrBuf *sb, ModernValueGraph *graph) {
	if (!sb || !graph) {
		return;
	}
	r_strbuf_append (sb, "snapshot.value:\n");
	ut64 path[MODERN_VALUE_MAX_DEPTH + 2] = { 0 };
	modern_value_text_node (sb, graph, graph->root_ref, 1, 0, path, 0);
}

const char *modern_value_graph_root_kind(ModernValueGraph *graph) {
	if (!graph || graph->root_ref >= graph->valid_refs_count) {
		return "out_of_range";
	}
	ModernValueNode *node = modern_value_graph_node (graph, graph->root_ref);
	return node && node->kind? node->kind: "unknown";
}

void modern_slot_fini(ModernPoolSlot *info) {
	if (!info) {
		return;
	}
	free (info->resolved_name);
	memset (info, 0, sizeof (*info));
	info->resolved_cid = -1;
	info->resolved_code_index = UT64_MAX;
}

static void modern_pool_slot_info_set_resolved(ModernPoolSlot *out, const ModernResolvedRef *resolved) {
	if (!out || !resolved) {
		return;
	}
	out->resolved_kind = resolved->kind;
	out->resolved_cid = resolved->cid;
	out->resolved_code_index = resolved->code_index;
	if (R_STR_ISNOTEMPTY (resolved->name)) {
		out->resolved_name = strdup (resolved->name);
	}
}

bool modern_resolve_pp_slot(const ModernReq *req, ut64 pp_offset, ModernPoolSlot *out) {
	DartCtx *ctx = req? req->ctx: NULL;
	if (!ctx || !out || !modern_supported (ctx)) {
		return false;
	}
	memset (out, 0, sizeof (*out));
	out->resolved_cid = -1;
	out->resolved_code_index = UT64_MAX;
	ModernClusterMeta *meta = modern_parse_cluster_meta (ctx, req->cluster_start, req->cluster_end, req->num_clusters, req->num_base_objects);
	if (!meta) {
		return false;
	}
	ModernRefResolver resolver = { 0 };
	bool have_resolver = modern_ref_resolver_init (&resolver, ctx, meta, req->num_clusters, req->num_base_objects);
	const ModernCidCache cids = modern_cid_cache_init (ctx->layout);
	bool done = false;
	bool ok = false;
	for (ut64 i = 0; i < req->num_clusters && !done; i++) {
		ModernClusterMeta *m = &meta[i];
		if (m->fill_kind != MODERN_FILL_OBJECT_POOL || !m->fill_parsed || !m->fill_ok || m->fill_offset >= m->fill_end || !m->count) {
			continue;
		}
		ClusterStream s = {
			.ctx = ctx,
			.cursor = m->fill_offset,
			.end = m->fill_end,
};
		for (ut64 pool_index = 0; pool_index < m->count && !done; pool_index++) {
			ut64 length = 0;
			if (!cs_read_unsigned (&s, &length)) {
				break;
			}
			if (!length) {
				// Dart 3.13 serializes the empty base ObjectPool in an early
				// cluster ahead of the global pool; keep looking past it.
				continue;
			}
			done = true;
			for (ut64 entry_index = 0; entry_index < length; entry_index++) {
				ModernPoolEntry entry;
				if (!modern_read_pool_entry (&s, ctx, entry_index, &entry)) {
					break;
				}
				ut64 entry_pp = modern_pool_entry_pp_offset (ctx, entry_index);
				if (entry_pp != pp_offset) {
					continue;
				}
				modern_resolve_pool_entry (have_resolver? &resolver: NULL, &cids, entry.type, entry.behavior, entry.ref, &entry.resolved);
				out->valid = true;
				out->cluster_index = i;
				out->pool_index = pool_index;
				out->pool_ref = m->start_ref + pool_index;
				out->length = length;
				out->index = entry_index;
				out->pool_offset = modern_pool_entry_pool_offset (ctx, entry_index);
				out->pp_offset = entry_pp;
				out->stream_offset = entry.stream_offset;
				out->value_offset = entry.value_offset;
				out->ref = entry.ref;
				out->raw = entry.raw;
				out->bits = entry.bits;
				out->type = entry.type;
				out->patch = entry.patch;
				out->behavior = entry.behavior;
				out->type_name = modern_pool_entry_type_name (entry.type);
				out->patch_name = modern_pool_entry_patch_name (entry.patch);
				out->behavior_name = modern_pool_entry_behavior_name (entry.behavior);
				modern_pool_slot_info_set_resolved (out, &entry.resolved);
				modern_resolved_ref_fini (&entry.resolved);
				ok = true;
				break;
			}
		}
	}
	modern_ref_resolver_fini (&resolver);
	modern_cluster_meta_free (meta, req->num_clusters);
	return ok;
}

#define MODERN_POOL_VALUE_MAX_DEPTH 8
#define MODERN_POOL_VALUE_MAX_REFS 4096

typedef struct {
	const ModernRefResolver *resolver;
	const ModernCidCache *cids;
	ModernPoolStrRefCb cb;
	void *user;
	HtUP *seen;
	ut64 pp_offset;
	ut64 pp_base;
	ut64 pool_ref;
	ut64 pool_index;
	ut64 entry_index;
	bool values_only;
	bool via_collection;
	ut64 remaining;
	ut64 *value_offsets;
} ModernPoolStringRefCollector;

static void modern_emit_pool_string_ref(ModernPoolStringRefCollector *collector, ut64 target_ref, const char *target_kind, ut64 field_index, ut64 string_ref) {
	const ModernRefResolver *resolver = collector? collector->resolver: NULL;
	if (!collector || !resolver || !collector->cb || string_ref >= resolver->refs_count || R_STR_ISEMPTY (resolver->strings_by_ref[string_ref])) {
		return;
	}
	ModernPoolStrRef info = {
		.pp_offset = collector->pp_offset,
		.pp_base = collector->pp_base,
		.pool_ref = collector->pool_ref,
		.pool_index = collector->pool_index,
		.entry_index = collector->entry_index,
		.target_ref = target_ref,
		.target_kind = target_kind,
		.field_index = field_index,
		.string_ref = string_ref,
		.string_addr = resolver->string_addr_by_ref[string_ref],
		.string_flags = resolver->string_flags_by_ref[string_ref],
		.via_collection = collector->via_collection,
		.string_value = resolver->strings_by_ref[string_ref],
};
	collector->cb (&info, collector->user);
}

static bool modern_collect_ref_strings(ModernPoolStringRefCollector *collector, ut64 target_ref, const char *target_kind, ut64 field_index, int depth);

static bool modern_collect_array_strings(ModernPoolStringRefCollector *collector, const ModernClusterMeta *meta, ut64 target_ref, bool weak, int depth) {
	const ModernRefResolver *resolver = collector->resolver;
	ClusterStream s = { .ctx = resolver->ctx, .cursor = meta->fill_offset, .end = meta->fill_end };
	if (!collector->value_offsets[meta->start_ref]) {
		for (ut64 i = 0; i < meta->count; i++) {
			collector->value_offsets[meta->start_ref + i] = s.cursor;
			ut64 length = 0;
			ut64 ref = 0;
			if (!cs_read_unsigned (&s, &length) || (!weak && !cs_read_ref_id (&s, &ref))) {
				collector->value_offsets[meta->start_ref] = 0;
				return false;
			}
			for (ut64 j = 0; j < length; j++) {
				if (!cs_read_ref_id (&s, &ref)) {
					collector->value_offsets[meta->start_ref] = 0;
					return false;
				}
			}
		}
	}
	s.cursor = collector->value_offsets[target_ref];
	ut64 length = 0;
	ut64 ref = 0;
	if (!cs_read_unsigned (&s, &length) || (!weak && !cs_read_ref_id (&s, &ref))) {
		return false;
	}
	for (ut64 j = 0; j < length && collector->remaining; j++) {
		if (!cs_read_ref_id (&s, &ref)) {
			return false;
		}
		(void)modern_collect_ref_strings (collector, ref, weak? "weak_array": "array", j, depth + 1);
	}
	return true;
}

static bool modern_collect_refs_object_strings(ModernPoolStringRefCollector *collector, const ModernClusterMeta *meta, const ModernFillSpec *spec, ut64 target_ref, int depth) {
	const ModernRefResolver *resolver = collector->resolver;
	ClusterStream s = { .ctx = resolver->ctx, .cursor = meta->fill_offset, .end = meta->fill_end };
	if (!collector->value_offsets[meta->start_ref]) {
		for (ut64 i = 0; i < meta->count; i++) {
			collector->value_offsets[meta->start_ref + i] = s.cursor;
			for (int j = 0; j < spec->num_refs; j++) {
				ut64 ref = 0;
				if (!cs_read_ref_id (&s, &ref)) {
					collector->value_offsets[meta->start_ref] = 0;
					return false;
				}
			}
			for (int j = 0; j < spec->scalar_count; j++) {
				if (!modern_skip_scalar (&s, spec->scalars[j])) {
					collector->value_offsets[meta->start_ref] = 0;
					return false;
				}
			}
		}
	}
	s.cursor = collector->value_offsets[target_ref];
	for (int j = 0; j < spec->num_refs && collector->remaining; j++) {
		ut64 ref = 0;
		if (!cs_read_ref_id (&s, &ref)) {
			return false;
		}
		(void)modern_collect_ref_strings (collector, ref, modern_fill_kind_name (meta->fill_kind), (ut64)j, depth + 1);
	}
	return true;
}

static bool modern_collect_class_strings(ModernPoolStringRefCollector *collector, const ModernClusterMeta *meta, const ModernFillSpec *spec, ut64 target_ref, int depth) {
	const ModernRefResolver *resolver = collector? collector->resolver: NULL;
	if (!collector || !resolver || !meta || !spec || target_ref < meta->start_ref || target_ref >= meta->start_ref + meta->count) {
		return false;
	}
	ClusterStream s = {
		.ctx = resolver->ctx,
		.cursor = meta->fill_offset,
		.end = meta->fill_end,
};
	ut64 target_index = target_ref - meta->start_ref;
	for (ut64 i = 0; i < meta->count; i++) {
		ut32 class_id = 0;
		ut32 tmp32 = 0;
		for (int j = 0; j < spec->num_refs; j++) {
			ut64 ref = 0;
			if (!cs_read_ref_id (&s, &ref)) {
				return false;
			}
			if (i == target_index) {
				(void)modern_collect_ref_strings (collector, ref, "class", (ut64)j, depth + 1);
			}
		}
		if (!cs_read_tagged32 (&s, &class_id) ||
			!cs_read_tagged32 (&s, &tmp32) ||
			!cs_read_tagged32 (&s, &tmp32) ||
			!cs_read_tagged32 (&s, &tmp32) ||
			!cs_read_tagged32 (&s, &tmp32) ||
			!cs_read_tagged32 (&s, &tmp32) ||
			!cs_read_tagged32 (&s, &tmp32)) {
			return false;
		}
		bool is_predefined = i < meta->main_count;
		bool is_top_level = modern_class_is_top_level (resolver->ctx? resolver->ctx->layout: NULL, class_id);
		if (is_predefined || !is_top_level) {
			ut64 bitmap = 0;
			if (!cs_read_unsigned (&s, &bitmap)) {
				return false;
			}
		}
		if (i == target_index) {
			return true;
		}
	}
	return false;
}

static bool modern_collect_instance_strings(ModernPoolStringRefCollector *collector, const ModernClusterMeta *meta, ut64 target_ref, int depth) {
	const ModernRefResolver *resolver = collector? collector->resolver: NULL;
	if (!collector || !resolver || !meta || target_ref < meta->start_ref || target_ref >= meta->start_ref + meta->count) {
		return false;
	}
	ClusterStream s = {
		.ctx = resolver->ctx,
		.cursor = meta->fill_offset,
		.end = meta->fill_end,
};
	ut64 bitmap = 0;
	if (!cs_read_unsigned (&s, &bitmap)) {
		return false;
	}
	const int word_size = resolver->ctx->compressed_word_size? resolver->ctx->compressed_word_size: 4;
	const int header_words = 8 / word_size;
	const int num_fields = R_MAX (meta->next_field_offset_words - header_words, 0);
	// Index the cluster once. Rescanning its prefix for every pool slot is
	// quadratic for large collections of const instances such as icons.
	if (!collector->value_offsets[meta->start_ref]) {
		for (ut64 i = 0; i < meta->count; i++) {
			collector->value_offsets[meta->start_ref + i] = s.cursor;
			for (int j = 0; j < num_fields; j++) {
				const int field_word = header_words + j;
				const bool unboxed = field_word < 64 && ((bitmap >> field_word) & 1ULL);
				ut32 tmp32 = 0;
				ut64 ref = 0;
				if (unboxed) {
					if (!cs_read_tagged32 (&s, &tmp32) || !cs_read_tagged32 (&s, &tmp32)) {
						collector->value_offsets[meta->start_ref] = 0;
						return false;
					}
				} else if (!cs_read_ref_id (&s, &ref)) {
					collector->value_offsets[meta->start_ref] = 0;
					return false;
				}
			}
		}
	}
	s.cursor = collector->value_offsets[target_ref];
	for (int j = 0; j < num_fields && collector->remaining; j++) {
		const int field_word = header_words + j;
		const bool unboxed = field_word < 64 && ((bitmap >> field_word) & 1ULL);
		if (unboxed) {
			ut32 tmp32 = 0;
			if (!cs_read_tagged32 (&s, &tmp32) || !cs_read_tagged32 (&s, &tmp32)) {
				return false;
			}
		} else {
			ut64 ref = 0;
			if (!cs_read_ref_id (&s, &ref)) {
				return false;
			}
			(void)modern_collect_ref_strings (collector, ref, "instance", (ut64)j, depth + 1);
		}
	}
	return true;
}

static bool modern_collect_ref_strings(ModernPoolStringRefCollector *collector, ut64 target_ref, const char *target_kind, ut64 field_index, int depth) {
	const ModernRefResolver *resolver = collector? collector->resolver: NULL;
	if (!collector || !resolver || !collector->remaining) {
		return false;
	}
	collector->remaining--;
	if (!target_ref || target_ref >= resolver->refs_count || depth > (collector->values_only? MODERN_POOL_VALUE_MAX_DEPTH: 2)) {
		return false;
	}
	ut64 previous_depth = (ut64)ht_up_find (collector->seen, target_ref, NULL);
	if (previous_depth && previous_depth <= (ut64)depth + 1) {
		return true;
	}
	if (previous_depth) {
		ht_up_update (collector->seen, target_ref, (void *) (ut64) (depth + 1));
	} else {
		ht_up_insert (collector->seen, target_ref, (void *) (ut64) (depth + 1));
	}
	// Isolate base objects can include VM strings without a local cluster.
	if (R_STR_ISNOTEMPTY (resolver->strings_by_ref[target_ref])) {
		modern_emit_pool_string_ref (collector, target_ref, target_kind, field_index, target_ref);
		return true;
	}
	const ModernClusterMeta *meta = modern_resolver_cluster_for_ref (resolver, target_ref);
	if (!meta) {
		return false;
	}
	if (modern_is_string_cid (collector->cids, meta->cid)) {
		modern_emit_pool_string_ref (collector, target_ref, target_kind, field_index, target_ref);
		return true;
	}
	if (!meta->fill_parsed || !meta->fill_ok || meta->fill_offset >= meta->fill_end || !meta->count) {
		return false;
	}
	const ModernCidCache *cids = collector->cids;
	bool array = modern_is_array_cid (cids, meta->cid);
	bool weak = modern_cid_eq (meta->cid, cids->weak_array);
	bool collection = array || weak || modern_cid_eq (meta->cid, cids->map) ||
		modern_cid_eq (meta->cid, cids->const_map) || modern_cid_eq (meta->cid, cids->set) ||
		modern_cid_eq (meta->cid, cids->const_set) || modern_cid_eq (meta->cid, cids->growable_array);
	if (collector->values_only && !collection && meta->fill_kind != MODERN_FILL_INSTANCE) {
		return false;
	}
	if (collection) {
		bool previous = collector->via_collection;
		collector->via_collection = true;
		bool ok;
		if (array || weak) {
			ok = modern_collect_array_strings (collector, meta, target_ref, weak, depth);
		} else {
			ModernFillSpec spec = modern_get_fill_spec (cids, meta->cid);
			ok = modern_collect_refs_object_strings (collector, meta, &spec, target_ref, depth);
		}
		collector->via_collection = previous;
		return ok;
	}
	if (meta->fill_kind == MODERN_FILL_CLASS) {
		ModernFillSpec spec = modern_get_fill_spec (collector->cids, meta->cid);
		return modern_collect_class_strings (collector, meta, &spec, target_ref, depth);
	}
	if (meta->fill_kind == MODERN_FILL_REFS) {
		ModernFillSpec spec = modern_get_fill_spec (collector->cids, meta->cid);
		return modern_collect_refs_object_strings (collector, meta, &spec, target_ref, depth);
	}
	if (meta->fill_kind == MODERN_FILL_INSTANCE) {
		return modern_collect_instance_strings (collector, meta, target_ref, depth);
	}
	return false;
}

static bool modern_collect_pool_strrefs_internal(const ModernReq *req, HtUP *pp_offsets, ModernPoolStrRefCb cb, void *user, bool values_only) {
	DartCtx *ctx = req? req->ctx: NULL;
	if (!ctx || !cb || !modern_supported (ctx)) {
		return false;
	}
	ModernClusterMeta *meta = modern_parse_cluster_meta (ctx, req->cluster_start, req->cluster_end, req->num_clusters, req->num_base_objects);
	if (!meta) {
		return false;
	}
	ModernRefResolver resolver = { 0 };
	bool ok = modern_ref_resolver_init (&resolver, ctx, meta, req->num_clusters, req->num_base_objects);
	if (!ok) {
		modern_cluster_meta_free (meta, req->num_clusters);
		return false;
	}
	ut64 *value_offsets = (ut64 *)calloc ((size_t)resolver.refs_count, sizeof (ut64));
	if (!value_offsets) {
		modern_ref_resolver_fini (&resolver);
		modern_cluster_meta_free (meta, req->num_clusters);
		return false;
	}

	const ModernCidCache cids = modern_cid_cache_init (ctx->layout);
	for (ut64 i = 0; i < req->num_clusters; i++) {
		ModernClusterMeta *m = &meta[i];
		if (m->fill_kind != MODERN_FILL_OBJECT_POOL || !m->fill_parsed || !m->fill_ok || m->fill_offset >= m->fill_end || !m->count) {
			continue;
		}
		ClusterStream s = {
			.ctx = ctx,
			.cursor = m->fill_offset,
			.end = m->fill_end,
};
		for (ut64 pool_index = 0; pool_index < m->count; pool_index++) {
			ut64 pool_paddr = s.cursor;
			bool has_paddr = modern_vaddr_to_paddr (ctx, s.cursor, &pool_paddr);
			ut64 pp_base = modern_pp_vaddr_from_paddr (ctx, pool_paddr, has_paddr);
			ut64 length = 0;
			if (!cs_read_unsigned (&s, &length)) {
				ok = false;
				break;
			}
			for (ut64 entry_index = 0; entry_index < length; entry_index++) {
				ModernPoolEntry entry;
				if (!modern_read_pool_entry (&s, ctx, entry_index, &entry)) {
					ok = false;
					break;
				}
				ut64 pp_offset = modern_pool_entry_pp_offset (ctx, entry_index);
				if (pp_offsets && !ht_up_find (pp_offsets, pp_offset, NULL)) {
					continue;
				}
				if (entry.behavior != 0 || entry.type != 1 || !entry.ref) {
					continue;
				}
				HtUP *seen = ht_up_new0 ();
				ModernPoolStringRefCollector collector = {
					.resolver = &resolver,
					.cids = &cids,
					.cb = cb,
					.user = user,
					.seen = seen,
					.pp_offset = pp_offset,
					.pp_base = pp_base,
					.pool_ref = m->start_ref + pool_index,
					.pool_index = pool_index,
					.entry_index = entry_index,
					.values_only = values_only,
					.remaining = MODERN_POOL_VALUE_MAX_REFS,
					.value_offsets = value_offsets,
};
				(void)modern_collect_ref_strings (&collector, entry.ref, "object_pool.entry", entry_index, 0);
				ht_up_free (seen);
			}
			if (!ok) {
				break;
			}
		}
		if (!ok) {
			break;
		}
	}
	free (value_offsets);
	modern_ref_resolver_fini (&resolver);
	modern_cluster_meta_free (meta, req->num_clusters);
	return ok;
}

bool modern_collect_pool_strrefs(const ModernReq *req, HtUP *pp_offsets, ModernPoolStrRefCb cb, void *user) {
	return modern_collect_pool_strrefs_internal (req, pp_offsets, cb, user, false);
}

// Follow bounded value graphs through instances and collections, excluding
// unrelated metadata graphs and preserving the pool object's actual kind.
bool modern_collect_pool_value_strrefs(const ModernReq *req, HtUP *pp_offsets, ModernPoolStrRefCb cb, void *user) {
	return modern_collect_pool_strrefs_internal (req, pp_offsets, cb, user, true);
}

static ut64 modern_find_sb(const ModernReq *req) {
	DartCtx *ctx = req? req->ctx: NULL;
	if (!ctx) {
		return 0;
	}
	const ut64 bases[] = { ctx->iso_data, ctx->vm_data };
	for (size_t i = 0; i < R_ARRAY_SIZE (bases); i++) {
		const ut64 sb = bases[i];
		DartSnapshotHeader hdr = { 0 };
		if (!sb || sb >= req->cluster_end || !dart_snapshot_header_read (ctx, sb, &hdr) || !hdr.ok) {
			continue;
		}
		if (hdr.cluster_start == req->cluster_start && hdr.total_len == req->cluster_end - sb) {
			return sb;
		}
	}
	return 0;
}

bool modern_collect_direct_pool_strrefs(const ModernReq *req, HtUP *pp_offsets, ModernPoolStrRefCb cb, void *user) {
	DartCtx *ctx = req? req->ctx: NULL;
	const ut64 sb = modern_find_sb (req);
	if (!ctx || !sb || !cb || !modern_supported (ctx)) {
		return false;
	}
	ModernClusterMeta *meta = modern_parse_cluster_meta (ctx, req->cluster_start, req->cluster_end, req->num_clusters, req->num_base_objects);
	if (!meta) {
		return false;
	}
	ModernDirectStringResolver resolver = { 0 };
	bool ok = modern_direct_string_resolver_init (&resolver, ctx, meta, req->num_clusters, req->num_base_objects, sb, req->cluster_end - sb);
	if (!ok) {
		modern_cluster_meta_free (meta, req->num_clusters);
		return false;
	}
	bool found_pool = false;
	for (ut64 i = 0; i < req->num_clusters; i++) {
		ModernClusterMeta *m = &meta[i];
		if (m->fill_kind != MODERN_FILL_OBJECT_POOL || !m->fill_parsed || !m->fill_ok || m->fill_offset >= m->fill_end || !m->count) {
			continue;
		}
		found_pool = true;
		ClusterStream s = {
			.ctx = ctx,
			.cursor = m->fill_offset,
			.end = m->fill_end,
};
		for (ut64 pool_index = 0; pool_index < m->count; pool_index++) {
			ut64 length = 0;
			if (!cs_read_unsigned (&s, &length)) {
				ok = false;
				break;
			}
			for (ut64 entry_index = 0; entry_index < length; entry_index++) {
				ModernPoolEntry entry;
				if (!modern_read_pool_entry (&s, ctx, entry_index, &entry)) {
					ok = false;
					break;
				}
				ut64 pp_offset = modern_pool_entry_pp_offset (ctx, entry_index);
				if (pp_offsets && !ht_up_find (pp_offsets, pp_offset, NULL)) {
					continue;
				}
				if (entry.behavior != 0 || entry.type != 1 || !entry.ref || entry.ref >= resolver.refs_count || R_STR_ISEMPTY (resolver.strings_by_ref[entry.ref])) {
					continue;
				}
				ModernPoolStrRef info = {
					.pp_offset = pp_offset,
					.pool_ref = m->start_ref + pool_index,
					.pool_index = pool_index,
					.entry_index = entry_index,
					.target_ref = entry.ref,
					.target_kind = "object_pool.entry",
					.field_index = entry_index,
					.string_ref = entry.ref,
					.string_addr = resolver.string_addr_by_ref[entry.ref],
					.string_value = resolver.strings_by_ref[entry.ref],
};
				cb (&info, user);
			}
			if (!ok) {
				break;
			}
		}
		if (!ok) {
			break;
		}
	}
	modern_direct_string_resolver_fini (&resolver);
	modern_cluster_meta_free (meta, req->num_clusters);
	return ok && found_pool;
}

static bool modern_object_pool_string_ref_exists(RList *refs, const ModernPoolStrRef *info, const char *kind) {
	RListIter *it;
	DartStringRef *sr;
	r_list_foreach (refs, it, sr) {
		if (sr && sr->object_ref == info->pool_ref && sr->field_offset == (ut32)info->entry_index && sr->kind && !strcmp (sr->kind, kind)) {
			return true;
		}
	}
	return false;
}

static void modern_add_object_pool_string_ref(DartStringInfo *si, const ModernPoolStrRef *info) {
	bool indirect = strcmp (info->target_kind, "object_pool.entry") != 0;
	const char *kind = info->via_collection? "object_pool.collection": indirect? "object_pool.instance_field"
										: "object_pool.entry";
	if (modern_object_pool_string_ref_exists (si->references, info, kind)) {
		return;
	}
	DartStringRef *sr = R_NEW0 (DartStringRef);
	sr->object_ref = info->pool_ref;
	sr->source_addr = info->pp_base + info->pp_offset;
	sr->object_type = DART_REF_OTHER;
	sr->field_offset = (ut32)info->entry_index;
	sr->kind = strdup (kind);
	sr->object_name = r_str_newf ("pool=%" PRIu64 " index=%" PRIu64 " entry=%" PRIu64 " pp_off=0x%" PFMT64x, (uint64_t)info->pool_ref, (uint64_t)info->pool_index, (uint64_t)info->entry_index, info->pp_offset);
	if (info->via_collection) {
		sr->object_name = r_str_appendf (sr->object_name, " leaf=%s[%" PRIu64 "]", info->target_kind, (uint64_t)info->field_index);
	} else if (indirect) {
		sr->object_name = r_str_appendf (sr->object_name, " field=%" PRIu64, (uint64_t)info->field_index);
	}
	r_list_append (si->references, sr);
}

typedef struct {
	RList *strings;
	HtUP *seen_refs;
	ut64 *next_ref;
} ModernPoolStringExtractCtx;

static void modern_append_object_pool_string(const ModernPoolStrRef *info, void *user) {
	ModernPoolStringExtractCtx *ux = user;
	DartStringInfo *si = ht_up_find (ux->seen_refs, info->string_ref, NULL);
	if (!si) {
		si = R_NEW0 (DartStringInfo);
		si->ref_id = ux->next_ref? (*ux->next_ref)++: 0;
		si->value = strdup (info->string_value);
		si->length = (ut32)strlen (si->value);
		si->flags = info->string_flags | DART_STRING_CANONICAL | DART_STRING_OBJECT_POOL;
		si->address = info->string_addr;
		si->category = dart_string_classify_value (si->value);
		si->references = r_list_newf ((RListFree)dart_string_ref_free);
		r_list_append (ux->strings, si);
		ht_up_insert (ux->seen_refs, info->string_ref, si);
	}
	modern_add_object_pool_string_ref (si, info);
}

bool modern_extract_pool_strings(const ModernReq *req, RList *strings, HtUP *seen, ut64 *next_ref) {
	if (!strings || !seen) {
		return false;
	}
	ModernPoolStringExtractCtx ux = { strings, seen, next_ref };
	return modern_collect_pool_value_strrefs (req, NULL, modern_append_object_pool_string, &ux);
}

// Walk every direct (tagged, snapshotable) ObjectPool entry once and hand the
// caller its resolved kind/name/code_index. This is the single-pass batch
// counterpart of the per-slot `-O` decode, used by the analysis so PP-slot
// comments can show what a slot actually holds instead of a bare offset.
bool modern_collect_direct_pool_refs(const ModernReq *req, ModernPoolRefCb cb, void *user) {
	DartCtx *ctx = req? req->ctx: NULL;
	if (!ctx || !cb || !modern_supported (ctx)) {
		return false;
	}
	ModernClusterMeta *meta = modern_parse_cluster_meta (ctx, req->cluster_start, req->cluster_end, req->num_clusters, req->num_base_objects);
	if (!meta) {
		return false;
	}
	ModernRefResolver resolver = { 0 };
	bool ok = modern_ref_resolver_init (&resolver, ctx, meta, req->num_clusters, req->num_base_objects);
	if (!ok) {
		modern_cluster_meta_free (meta, req->num_clusters);
		return false;
	}
	const ModernCidCache cids = modern_cid_cache_init (ctx->layout);
	for (ut64 i = 0; i < req->num_clusters && ok; i++) {
		ModernClusterMeta *m = &meta[i];
		if (m->fill_kind != MODERN_FILL_OBJECT_POOL || !m->fill_parsed || !m->fill_ok || m->fill_offset >= m->fill_end || !m->count) {
			continue;
		}
		ClusterStream s = {
			.ctx = ctx,
			.cursor = m->fill_offset,
			.end = m->fill_end,
};
		for (ut64 pool_index = 0; pool_index < m->count && ok; pool_index++) {
			ut64 length = 0;
			if (!cs_read_unsigned (&s, &length)) {
				ok = false;
				break;
			}
			for (ut64 entry_index = 0; entry_index < length; entry_index++) {
				ModernPoolEntry entry;
				if (!modern_read_pool_entry (&s, ctx, entry_index, &entry)) {
					ok = false;
					break;
				}
				// Skip only plain immediates (raw Smi constants already shown in
				// the disassembly). Everything else - tagged objects, native
				// function stubs and reset/bootstrap behaviors - gets labeled by
				// its kind so no slot is left as a bare offset.
				if (entry.behavior == 0 && entry.type == 0) {
					continue;
				}
				ModernResolvedRef resolved;
				modern_resolve_pool_entry (&resolver, &cids, entry.type, entry.behavior, entry.ref, &resolved);
				if (R_STR_ISEMPTY (resolved.kind)) {
					modern_resolved_ref_fini (&resolved);
					continue;
				}
				ut64 value_addr = entry.ref < resolver.refs_count? resolver.string_addr_by_ref[entry.ref]: 0;
				ModernPoolRefInfo info = {
					.pp_offset = modern_pool_entry_pp_offset (ctx, entry_index),
					.pool_ref = m->start_ref + pool_index,
					.pool_index = pool_index,
					.entry_index = entry_index,
					.ref = entry.ref,
					.kind = resolved.kind,
					.name = resolved.name,
					.cid = resolved.cid,
					.code_index = resolved.code_index,
					.value_addr = value_addr,
};
				cb (&info, user);
				modern_resolved_ref_fini (&resolved);
			}
		}
	}
	modern_ref_resolver_fini (&resolver);
	modern_cluster_meta_free (meta, req->num_clusters);
	return ok;
}

bool modern_emit_summary(const ModernSummaryReq *req) {
	if (!req || !req->ctx) {
		return false;
	}
	ModernClusterMeta *meta = modern_parse_cluster_meta (req->ctx, req->cluster_start, req->cluster_end, req->num_clusters, req->num_base_objects);
	if (!meta) {
		return false;
	}
	ut64 emit_count = req->num_clusters;
	if (req->limit > 0 && (ut64)req->limit < emit_count) {
		emit_count = (ut64)req->limit;
	}
	ModernEmitCtx emit = {
		.ctx = req->ctx,
		.all_meta = meta,
		.num_clusters = req->num_clusters,
		.num_base_objects = req->num_base_objects,
		.limit = req->limit,
		.detail = req->detail,
		.r2_scope = req->r2_scope,
		.sb = req->sb,
		.pj = req->pj,
};
	for (ut64 i = 0; i < emit_count; i++) {
		emit.cluster_index = i;
		if (req->pj) {
			modern_emit_cluster_json (&emit, &meta[i]);
		} else if (req->sb && req->r2_scope) {
			modern_emit_cluster_r2 (&emit, &meta[i]);
		} else if (req->sb) {
			modern_emit_cluster_text (&emit, &meta[i]);
		}
	}
	if (req->sb && emit_count < req->num_clusters) {
		if (req->r2_scope) {
			r_strbuf_appendf (req->sb, "'# dart.%s.clusters.omitted=%" PRIu64 " by -l\n", req->r2_scope, (uint64_t) (req->num_clusters - emit_count));
		} else {
			r_strbuf_appendf (req->sb, "  ... %" PRIu64 " clusters omitted by -l\n", (uint64_t) (req->num_clusters - emit_count));
		}
	}
	modern_cluster_meta_free (meta, req->num_clusters);
	return true;
}

bool modern_build_pp(const ModernReq *req, DartPpInfo *out) {
	DartCtx *ctx = req? req->ctx: NULL;
	const ut64 sb = modern_find_sb (req);
	if (!ctx || !sb || !out) {
		return false;
	}
	memset (out, 0, sizeof (*out));
	ModernClusterMeta *meta = modern_parse_cluster_meta (ctx, req->cluster_start, req->cluster_end, req->num_clusters, req->num_base_objects);
	if (!meta) {
		return false;
	}
	ModernEmitCtx emit = { .ctx = ctx };
	bool ok = false;
	for (ut64 i = 0; i < req->num_clusters; i++) {
		ModernClusterMeta *m = &meta[i];
		if (m->fill_kind != MODERN_FILL_OBJECT_POOL || !m->fill_parsed || !m->fill_ok || m->fill_offset >= m->fill_end || m->count == 0) {
			continue;
		}
		emit.cluster_index = i;
		ClusterStream s = {
			.ctx = ctx,
			.cursor = m->fill_offset,
			.end = m->fill_end,
};
		for (ut64 pool_index = 0; pool_index < m->count; pool_index++) {
			const ut64 pool_stream = s.cursor;
			emit.pool_index = pool_index;
			emit.pool_ref = m->start_ref + pool_index;
			ok = modern_build_pp_image_from_pool (&emit, m, pool_stream, out);
			if (ok) {
				out->snapshot_base = sb;
				out->data_image_base = dart_snapshot_data_image_base (sb, req->cluster_end - sb);
				r_str_ncpy (out->snapshot_label, sb == ctx->iso_data? "Isolate": "VM", sizeof (out->snapshot_label));
				break;
			}
			if (!modern_skip_pool_payload_for_pp (&s)) {
				break;
			}
		}
		if (ok) {
			break;
		}
	}
	modern_cluster_meta_free (meta, req->num_clusters);
	return ok;
}

static int modern_name_quality(const char *name) {
	if (R_STR_ISEMPTY (name)) {
		return 0;
	}
	if (strstr (name, "AnonymousClosure")) {
		return 20;
	}
	if (r_str_startswith (name, "method.")) {
		return 100;
	}
	if (strchr (name, '.')) {
		return 60;
	}
	return 40;
}

static void modern_set_name_for_code_index(DartCtx *ctx, ut64 code_index, char *name) {
	if (!ctx->name_by_code_index || code_index >= ctx->name_by_code_index_count || R_STR_ISEMPTY (name)) {
		free (name);
		return;
	}
	char *old = ctx->name_by_code_index[code_index];
	if (!old || modern_name_quality (name) > modern_name_quality (old) || strlen (name) > strlen (old)) {
		free (old);
		ctx->name_by_code_index[code_index] = name;
		return;
	}
	free (name);
}

static const char *modern_lookup_operator_name(const char *name) {
	if (R_STR_ISEMPTY (name)) {
		return NULL;
	}
	for (int i = 0; modern_op_name_map[i].op; i++) {
		if (!strcmp (name, modern_op_name_map[i].op)) {
			return modern_op_name_map[i].name;
		}
	}
	return NULL;
}

static const char *modern_resolve_ref_name(const ModernRefNameMap *names, ut64 ref, int depth) {
	if (!names || !ref || ref >= names->refs_count || depth > 8) {
		return NULL;
	}
	if (names->class_name_ref[ref] && names->class_name_ref[ref] < names->refs_count) {
		return names->strings_by_ref[names->class_name_ref[ref]];
	}
	if (names->library_name_ref[ref] && names->library_name_ref[ref] < names->refs_count) {
		return names->strings_by_ref[names->library_name_ref[ref]];
	}
	if (names->patch_wrapped_ref[ref]) {
		return modern_resolve_ref_name (names, names->patch_wrapped_ref[ref], depth + 1);
	}
	if (names->function_name_ref[ref] && names->function_name_ref[ref] < names->refs_count) {
		return names->strings_by_ref[names->function_name_ref[ref]];
	}
	return NULL;
}

static char *modern_build_full_name(DartCtx *ctx, const char *owner_name, const char *method_name) {
	if (R_STR_ISEMPTY (method_name)) {
		return NULL;
	}
	char *owner_dup = owner_name? strdup (owner_name): NULL;
	char *method_dup = strdup (method_name);
	if (owner_dup) {
		dart_obf_apply (ctx, &owner_dup);
		if (!strcmp (owner_dup, "::")) {
			free (owner_dup);
			owner_dup = NULL;
		}
	}
	dart_obf_apply (ctx, &method_dup);
	if (method_dup && !strcmp (method_dup, "AnonymousClosure")) {
		free (method_dup);
		method_dup = strdup ("_anon_closure");
	}
	const char *op_name = modern_lookup_operator_name (method_dup);
	if (op_name) {
		free (method_dup);
		method_dup = r_str_newf ("op_%s", op_name);
	}
	char *full = owner_dup && *owner_dup
		? r_str_newf ("method.%s.%s", owner_dup, method_dup)
		: r_str_newf ("method.%s", method_dup);
	r_name_filter (full, 0);
	free (owner_dup);
	free (method_dup);
	return full;
}

static bool modern_read_cluster_string_full(ClusterStream *s, char **out, ut32 *out_len, ut32 *out_flags, ut64 *out_payload_addr) {
	ut64 encoded = 0;
	if (!cs_read_unsigned (s, &encoded)) {
		return false;
	}
	ut64 length = encoded >> 1;
	bool is_two_byte = (encoded & 1) != 0;
	ut64 payload_addr = s->cursor;
	if (out_payload_addr) {
		*out_payload_addr = payload_addr;
	}
	if (out_flags) {
		*out_flags = is_two_byte? DART_STRING_TWO_BYTE: 0;
	}
	if (length == 0) {
		*out = strdup ("");
		if (out_len) {
			*out_len = 0;
		}
		return true;
	}
	if (is_two_byte) {
		ut64 nbytes = length * 2;
		if (nbytes > INT32_MAX) {
			return false;
		}
		ut8 *raw = (ut8 *)calloc ((size_t)nbytes + 1, 1);
		if (!raw || !cs_read_bytes (s, raw, (int)nbytes)) {
			free (raw);
			return false;
		}
		*out = dart_utf16le_to_utf8 (raw, nbytes);
		free (raw);
		if (out_len) {
			*out_len = *out? (ut32)strlen (*out): 0;
		}
		return true;
	}
	if (length > INT32_MAX) {
		return false;
	}
	char *value = (char *)calloc ((size_t)length + 1, 1);
	if (!value || !cs_read_bytes (s, (ut8 *)value, (int)length)) {
		free (value);
		return false;
	}
	*out = value;
	if (out_len) {
		*out_len = (ut32)length;
	}
	return true;
}

static bool modern_read_cluster_string(ClusterStream *s, char **out) {
	return modern_read_cluster_string_full (s, out, NULL, NULL, NULL);
}

typedef struct {
	char **strings_by_ref;
	ut64 *string_addr_by_ref;
	ut64 refs_count;
} ModernVmStringsWalk;

// The VM snapshot's canonical string cluster, unlike the isolate's, is not
// followed by a canonical-set table: skipping one here consumes the next
// cluster's bytes and desynchronises the rest of the walk. Read only the
// encoded lengths, which is why this cannot use the default alloc path.
static bool modern_vm_strings_alloc(ModernWalk *w, ClusterStream *s, ModernClusterMeta *m) {
	(void)w;
	ut64 count = 0;
	if (!cs_read_unsigned (s, &count)) {
		return false;
	}
	m->count = count;
	for (ut64 i = 0; i < count; i++) {
		ut64 encoded = 0;
		if (!cs_read_unsigned (s, &encoded)) {
			return false;
		}
	}
	return true;
}

static bool modern_vm_strings_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernVmStringsWalk *u = (ModernVmStringsWalk *)w->user;
	ut64 ref = m->start_ref;
	for (ut64 i = 0; i < m->count; i++, ref++) {
		char *value = NULL;
		ut64 payload_addr = 0;
		if (!modern_read_cluster_string_full (s, &value, NULL, NULL, &payload_addr)) {
			return false;
		}
		if (ref < u->refs_count && !u->strings_by_ref[ref]) {
			u->strings_by_ref[ref] = value;
			if (u->string_addr_by_ref) {
				u->string_addr_by_ref[ref] = payload_addr;
			}
		} else {
			free (value);
		}
	}
	return true;
}

static ut64 modern_load_rodata_strings(DartCtx *ctx, const ModernClusterMeta *meta, ut64 num_clusters, ut64 snapshot_base, ut64 snapshot_len, char **strings_by_ref, ut64 *string_addr_by_ref, ut64 refs_count) {
	if (!ctx || !ctx->layout || ctx->compressed_word_size != 8 || !meta || !snapshot_base || !snapshot_len || !strings_by_ref) {
		return 0;
	}
	const ModernCidCache cids = modern_cid_cache_init (ctx->layout);
	const ut64 object_alignment = ctx->layout->max_alignment? (ut64)ctx->layout->max_alignment: 16;
	const ut64 data_image_base = dart_snapshot_data_image_base (snapshot_base, snapshot_len);
	ut64 loaded = 0;
	for (ut64 cluster = 0; cluster < num_clusters; cluster++) {
		const ModernClusterMeta *m = &meta[cluster];
		if (!modern_is_string_cid (&cids, m->cid) || m->alloc_kind != MODERN_ALLOC_RODATA || !m->count) {
			continue;
		}
		ClusterStream s = {
			.ctx = ctx,
			.cursor = m->alloc_offset,
			.end = m->alloc_end,
};
		ut64 count = 0;
		ut64 running_offset = 0;
		if (!cs_read_unsigned (&s, &count) || count != m->count) {
			continue;
		}
		for (ut64 i = 0; i < count; i++) {
			ut64 delta = 0;
			if (!cs_read_unsigned (&s, &delta) || delta > (UT64_MAX - running_offset) / object_alignment) {
				break;
			}
			running_offset += delta * object_alignment;
			const ut64 ref = m->start_ref + i;
			if (ref >= refs_count || strings_by_ref[ref]) {
				continue;
			}
			const ut64 object_addr = data_image_base + running_offset;
			char *value = try_read_dart_string_dup (ctx, object_addr);
			if (value) {
				strings_by_ref[ref] = value;
				if (string_addr_by_ref) {
					string_addr_by_ref[ref] = object_addr + 16;
				}
				loaded++;
			}
		}
	}
	if (ctx->verbose > 1 && loaded) {
		fprintf (stderr, "[r2flutter] loaded %" PFMT64u " ROData strings from 0x%" PFMT64x "\n", loaded, data_image_base);
	}
	return loaded;
}

static bool modern_load_vm_base_strings(DartCtx *ctx, char **strings_by_ref, ut64 *string_addr_by_ref, ut64 refs_count) {
	if (!ctx->vm_data || refs_count == 0) {
		return false;
	}
	DartSnapshotHeader sh = { 0 };
	if (!dart_snapshot_header_read (ctx, ctx->vm_data, &sh) || !sh.ok || sh.nc == 0 || sh.nc > 10000) {
		return false;
	}
	ut64 cluster_start = sh.cluster_start;
	ut64 cluster_end = ctx->vm_data + sh.total_len;
	if (cluster_start >= cluster_end || sh.no == 0 || sh.no >= refs_count) {
		return false;
	}
	ModernClusterMeta *meta = (ModernClusterMeta *)calloc ((size_t)sh.nc, sizeof (ModernClusterMeta));
	if (!meta) {
		return false;
	}
	ClusterStream s = {
		.ctx = ctx,
		.cursor = cluster_start,
		.end = cluster_end,
};
	ModernVmStringsWalk user = { strings_by_ref, string_addr_by_ref, refs_count };
	ModernWalk w;
	modern_walk_init (&w, ctx, "vm base strings", meta, sh.nc, sh.nb + 1);
	w.on_string_alloc = modern_vm_strings_alloc;
	w.on_string_fill = modern_vm_strings_fill;
	w.user = &user;
	bool ok = modern_walk_alloc (&w, &s);
	if (ok) {
		modern_load_rodata_strings (ctx, meta, sh.nc, ctx->vm_data, sh.total_len, strings_by_ref, string_addr_by_ref, refs_count);
		w.keep_partial_fill = true;
		ok = modern_walk_fill (&w, &s);
	}
	modern_cluster_meta_free (meta, sh.nc);
	return ok;
}

static bool modern_can_extract_classes(DartCtx *ctx) {
	if (!modern_supported (ctx)) {
		return false;
	}
	// Both pointer widths are supported: the class/field fill readers decode
	// varint-encoded fields and scale word counts by ctx->compressed_word_size,
	// and rodata strings are loaded for cws==8 above.
	return ctx->compressed_word_size == 4 || ctx->compressed_word_size == 8;
}

static char *modern_dup_ref_name(DartCtx *ctx, char **strings_by_ref, ut64 refs_count, ut64 ref, const char *fallback, ut64 id) {
	char *name = NULL;
	if (ref > 0 && ref < refs_count && R_STR_ISNOTEMPTY (strings_by_ref[ref])) {
		name = strdup (strings_by_ref[ref]);
		dart_obf_apply (ctx, &name);
	}
	if (R_STR_ISEMPTY (name)) {
		free (name);
		name = r_str_newf ("%s_%" PFMT64u, fallback, id);
	}
	return name;
}

static DartClassInfo *modern_class_by_ref(const ModernClassExtractCtx *extract, ut64 ref) {
	if (!extract) {
		return NULL;
	}
	if (ref > 0 && ref < extract->refs_count && extract->class_by_ref && extract->class_by_ref[ref]) {
		return extract->class_by_ref[ref];
	}
	if (!extract->classes) {
		return NULL;
	}
	RListIter *it;
	DartClassInfo *ci;
	r_list_foreach (extract->classes, it, ci) {
		if (ci && ci->ref_id == ref) {
			return ci;
		}
	}
	return NULL;
}

static void modern_finalize_class_names(DartCtx *ctx, RList *classes, char **strings_by_ref, ut64 refs_count) {
	RListIter *cit;
	DartClassInfo *ci;
	r_list_foreach (classes, cit, ci) {
		if (!ci) {
			continue;
		}
		if (!ci->name) {
			ci->name = modern_dup_ref_name (ctx, strings_by_ref, refs_count, ci->name_ref, "class", ci->ref_id);
		}
		if (ci->fields) {
			RListIter *fit;
			DartFieldInfo *fi;
			r_list_foreach (ci->fields, fit, fi) {
				if (!fi) {
					continue;
				}
				if (!fi->name) {
					fi->name = modern_dup_ref_name (ctx, strings_by_ref, refs_count, fi->name_ref, "field", fi->ref_id);
				}
				if (!fi->type_name) {
					fi->type_name = strdup ("dynamic");
				}
			}
		}
		if (ci->methods) {
			RListIter *mit;
			DartMethodInfo *mi;
			r_list_foreach (ci->methods, mit, mi) {
				if (!mi) {
					continue;
				}
				if (!mi->name) {
					mi->name = modern_dup_ref_name (ctx, strings_by_ref, refs_count, mi->name_ref, "method", mi->ref_id);
				}
				if (!mi->owner_name) {
					mi->owner_name = strdup (ci->name);
				}
			}
		}
	}
}

static bool modern_read_mint_alloc(ModernWalk *w, ClusterStream *s, ModernClusterMeta *meta) {
	const ModernClassExtractCtx *extract = ((ModernClassWalk *)w->user)->extract;
	int64_t *mint_values = extract->mint_values;
	ut8 *mint_ok = extract->mint_ok;
	const ut64 refs_count = extract->refs_count;
	ut64 count = 0;
	if (!cs_read_unsigned (s, &count)) {
		return false;
	}
	if (count > 1000000) {
		return false;
	}
	meta->count = count;
	for (ut64 i = 0; i < count; i++) {
		int64_t value = 0;
		if (!cs_read_tagged64 (s, &value)) {
			return false;
		}
		ut64 ref = meta->start_ref + i;
		if (ref < refs_count) {
			mint_values[ref] = value;
			mint_ok[ref] = 1;
		}
	}
	return true;
}

static bool modern_read_class_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	const ModernClassExtractCtx *extract = ((ModernClassWalk *)w->user)->extract;
	DartCtx *ctx = extract->ctx;
	const int word_size = ctx->compressed_word_size? ctx->compressed_word_size: 4;
	ut64 ref = meta->start_ref;
	for (ut64 j = 0; j < meta->count; j++, ref++) {
		ut64 refs[13] = { 0 };
		ut32 class_id = 0;
		ut32 instance_size_words = 0;
		ut32 next_field_offset_words = 0;
		ut32 type_args_offset_words = 0;
		ut32 num_type_args = 0;
		ut32 num_native_fields = 0;
		ut32 state_bits = 0;
		ut64 bitmap = 0;
		bool bitmap_present = false;
		for (int k = 0; k < 13; k++) {
			if (!cs_read_ref_id (s, &refs[k])) {
				return false;
			}
		}
		if (!cs_read_tagged32 (s, &class_id) ||
			!cs_read_tagged32 (s, &instance_size_words) ||
			!cs_read_tagged32 (s, &next_field_offset_words) ||
			!cs_read_tagged32 (s, &type_args_offset_words) ||
			!cs_read_tagged32 (s, &num_type_args) ||
			!cs_read_tagged32 (s, &num_native_fields) ||
			!cs_read_tagged32 (s, &state_bits)) {
			return false;
		}
		bool is_predefined = j < meta->main_count;
		bool is_top_level = modern_class_is_top_level (ctx->layout, class_id);
		if (is_predefined || !is_top_level) {
			if (!cs_read_unsigned (s, &bitmap)) {
				return false;
			}
			bitmap_present = true;
		}
		(void)num_native_fields;
		(void)state_bits;
		DartClassInfo *ci = R_NEW0 (DartClassInfo);
		ci->ref_id = ref;
		ci->name_ref = refs[0];
		ci->library_ref = refs[7];
		ci->super_type_ref = refs[9];
		ci->class_id = class_id;
		ci->instance_size = instance_size_words * word_size;
		ci->next_field_offset = next_field_offset_words * word_size;
		ci->type_argument_offset = type_args_offset_words? type_args_offset_words * word_size: 0;
		ci->num_type_parameters = num_type_args;
		ci->field_bitmap = bitmap;
		ci->field_bitmap_present = bitmap_present;
		if (is_top_level) {
			ci->flags |= DART_CLASS_TOPLEVEL;
		}
		ci->fields = r_list_newf ((RListFree)dart_field_info_free);
		ci->interfaces = r_list_newf (NULL);
		ci->methods = r_list_newf ((RListFree)dart_method_info_free);
		r_list_append (extract->classes, ci);
		if (ref < extract->refs_count) {
			extract->class_by_ref[ref] = ci;
		}
	}
	return true;
}

static void modern_field_flags_from_kind(ut32 kind_bits, ut32 *out_flags) {
	ut32 flags = 0;
	if (kind_bits & (1U << 0)) {
		flags |= DART_FIELD_CONST;
	}
	if (kind_bits & (1U << 1)) {
		flags |= DART_FIELD_STATIC;
	}
	if (kind_bits & (1U << 2)) {
		flags |= DART_FIELD_FINAL;
	}
	if (kind_bits & (1U << 10)) {
		flags |= DART_FIELD_LATE;
	}
	*out_flags = flags;
}

static bool modern_read_field_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	const ModernClassExtractCtx *extract = ((ModernClassWalk *)w->user)->extract;
	DartCtx *ctx = extract->ctx;
	const int word_size = ctx->compressed_word_size? ctx->compressed_word_size: 4;
	ut64 ref = meta->start_ref;
	for (ut64 j = 0; j < meta->count; j++, ref++) {
		ut64 name_ref = 0;
		ut64 owner_ref = 0;
		ut64 type_ref = 0;
		ut64 initializer_ref = 0;
		ut32 kind_bits = 0;
		ut64 offset_ref = 0;
		if (!cs_read_ref_id (s, &name_ref) ||
			!cs_read_ref_id (s, &owner_ref) ||
			!cs_read_ref_id (s, &type_ref) ||
			!cs_read_ref_id (s, &initializer_ref) ||
			!cs_read_tagged32 (s, &kind_bits) ||
			!cs_read_ref_id (s, &offset_ref)) {
			return false;
		}
		(void)initializer_ref;
		DartClassInfo *owner = modern_class_by_ref (extract, owner_ref);
		if (!owner || !owner->fields) {
			continue;
		}
		DartFieldInfo *fi = R_NEW0 (DartFieldInfo);
		fi->ref_id = ref;
		fi->name_ref = name_ref;
		fi->owner_ref = owner_ref;
		fi->type_ref = type_ref;
		modern_field_flags_from_kind (kind_bits, &fi->flags);
		if (! (fi->flags & DART_FIELD_STATIC) && offset_ref < extract->refs_count && extract->mint_ok[offset_ref]) {
			int64_t word_off = extract->mint_values[offset_ref];
			if (word_off > 0 && word_off < INT32_MAX / word_size) {
				fi->offset = (ut32) (word_off * word_size);
			}
		}
		r_list_append (owner->fields, fi);
	}
	return true;
}

static bool modern_read_function_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	RList *methods = ((ModernClassWalk *)w->user)->methods;
	ut64 ref = meta->start_ref;
	for (ut64 j = 0; j < meta->count; j++, ref++) {
		ut64 name_ref = 0;
		ut64 owner_ref = 0;
		ut64 sig_ref = 0;
		ut64 data_ref = 0;
		ut64 code_index = 0;
		ut32 kind_tag = 0;
		if (!cs_read_ref_id (s, &name_ref) ||
			!cs_read_ref_id (s, &owner_ref) ||
			!cs_read_ref_id (s, &sig_ref) ||
			!cs_read_ref_id (s, &data_ref) ||
			!cs_read_unsigned (s, &code_index) ||
			!cs_read_tagged32 (s, &kind_tag)) {
			return false;
		}
		DartMethodInfo *mi = R_NEW0 (DartMethodInfo);
		mi->ref_id = ref;
		mi->name_ref = name_ref;
		mi->owner_ref = owner_ref;
		mi->signature_ref = sig_ref;
		mi->data_ref = data_ref;
		mi->code_index = code_index? code_index - 1: UT64_MAX;
		mi->kind_tag = kind_tag;
		r_list_append (methods, mi);
	}
	return true;
}

// Functions of patched SDK code (dart:core, dart:async internals, and the
// top-level "::" class of those libraries) and their closures are owned by a
// PatchClass, which wraps the real class: attach them to that class.
static void modern_attach_methods(RList *methods, const ModernClassExtractCtx *extract, const ut64 *patch_wrapped_ref) {
	while (!r_list_empty (methods)) {
		DartMethodInfo *mi = (DartMethodInfo *)r_list_pop_head (methods);
		DartClassInfo *owner = modern_class_by_ref (extract, mi->owner_ref);
		if (!owner && patch_wrapped_ref && mi->owner_ref < extract->refs_count && patch_wrapped_ref[mi->owner_ref]) {
			owner = modern_class_by_ref (extract, patch_wrapped_ref[mi->owner_ref]);
		}
		if (owner && owner->methods) {
			r_list_append (owner->methods, mi);
		} else {
			dart_method_info_free (mi);
		}
	}
}

static void modern_free_strings(char **strings_by_ref, ut64 refs_count) {
	if (!strings_by_ref) {
		return;
	}
	for (ut64 i = 0; i < refs_count; i++) {
		free (strings_by_ref[i]);
	}
	free (strings_by_ref);
}

static bool modern_classes_read_strings(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernClassWalk *u = (ModernClassWalk *)w->user;
	ut64 ref = m->start_ref;
	for (ut64 i = 0; i < m->count; i++, ref++) {
		char *value = NULL;
		if (!modern_read_cluster_string (s, &value)) {
			return false;
		}
		if (ref < u->refs_count) {
			free (u->strings_by_ref[ref]);
			u->strings_by_ref[ref] = value;
		} else {
			free (value);
		}
	}
	return true;
}

static const ModernAllocHandler modern_classes_alloc_handlers[] = {
	{ DART_CID_MINT, modern_read_mint_alloc },
	{ 0, NULL },
};

// Library fill starts with name_ and url_; the url (package:foo/bar.dart,
// dart:core) is what tells app code from the SDK and its packages.
static bool modern_read_library_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	ModernClassWalk *u = (ModernClassWalk *)w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, meta->cid);
	ut64 ref = meta->start_ref;
	for (ut64 j = 0; j < meta->count; j++, ref++) {
		ut64 url_ref = 0;
		for (int k = 0; k < spec.num_refs; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
			if (k == 1) {
				url_ref = rv;
			}
		}
		for (int k = 0; k < spec.scalar_count; k++) {
			if (!modern_skip_scalar (s, spec.scalars[k])) {
				return false;
			}
		}
		if (ref < u->refs_count) {
			u->library_url_ref[ref] = url_ref;
		}
	}
	return true;
}

static bool modern_read_patch_class_fill(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *meta) {
	ModernClassWalk *u = (ModernClassWalk *)w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, meta->cid);
	ut64 ref = meta->start_ref;
	for (ut64 j = 0; j < meta->count; j++, ref++) {
		ut64 wrapped_ref = 0;
		for (int k = 0; k < spec.num_refs; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
			if (!k) {
				wrapped_ref = rv;
			}
		}
		for (int k = 0; k < spec.scalar_count; k++) {
			if (!modern_skip_scalar (s, spec.scalars[k])) {
				return false;
			}
		}
		if (ref < u->refs_count) {
			u->patch_wrapped_ref[ref] = wrapped_ref;
		}
	}
	return true;
}

static void modern_finalize_class_libraries(RList *classes, const ut64 *library_url_ref, char **strings_by_ref, ut64 refs_count) {
	RListIter *it;
	DartClassInfo *ci;
	r_list_foreach (classes, it, ci) {
		if (ci->library_name || !ci->library_ref || ci->library_ref >= refs_count) {
			continue;
		}
		const ut64 url_ref = library_url_ref[ci->library_ref];
		const char *url = url_ref && url_ref < refs_count? strings_by_ref[url_ref]: NULL;
		if (R_STR_ISNOTEMPTY (url)) {
			ci->library_name = strdup (url);
		}
	}
}

static const ModernFillHandler modern_classes_fill_handlers[] = {
	{ DART_CID_LIBRARY, modern_read_library_fill },
	{ DART_CID_PATCH_CLASS, modern_read_patch_class_fill },
	{ DART_CID_CLASS, modern_read_class_fill },
	{ DART_CID_FIELD, modern_read_field_fill },
	{ DART_CID_FUNCTION, modern_read_function_fill },
	{ 0, NULL },
};

bool modern_extract_classes(const ModernReq *req, RList *class_list) {
	DartCtx *ctx = req? req->ctx: NULL;
	if (!modern_can_extract_classes (ctx) || !class_list || req->cluster_start >= req->cluster_end || req->num_clusters == 0 || req->num_clusters > 100000) {
		return false;
	}
	const ut64 total_refs = ctx->num_base_objects + ctx->num_objects + 16;
	ModernClusterMeta *meta = (ModernClusterMeta *)calloc ((size_t)req->num_clusters, sizeof (ModernClusterMeta));
	char **strings_by_ref = (char **)calloc ((size_t)total_refs, sizeof (char *));
	DartClassInfo **class_by_ref = (DartClassInfo **)calloc ((size_t)total_refs, sizeof (DartClassInfo *));
	int64_t *mint_values = (int64_t *)calloc ((size_t)total_refs, sizeof (int64_t));
	ut8 *mint_ok = (ut8 *)calloc ((size_t)total_refs, 1);
	RList *tmp_classes = r_list_newf ((RListFree)dart_class_info_free);
	RList *tmp_methods = r_list_newf ((RListFree)dart_method_info_free);
	if (!meta || !strings_by_ref || !class_by_ref || !mint_values || !mint_ok) {
		modern_cluster_meta_free (meta, req->num_clusters);
		modern_free_strings (strings_by_ref, total_refs);
		free (class_by_ref);
		free (mint_values);
		free (mint_ok);
		r_list_free (tmp_classes);
		r_list_free (tmp_methods);
		return false;
	}
	modern_load_vm_base_strings (ctx, strings_by_ref, NULL, total_refs);
	ClusterStream s = {
		.ctx = ctx,
		.cursor = req->cluster_start,
		.end = req->cluster_end,
};
	ModernClassExtractCtx extract = { ctx, tmp_classes, class_by_ref, mint_values, mint_ok, total_refs };
	ut64 *library_url_ref = R_NEWS0 (ut64, total_refs);
	ut64 *patch_wrapped_ref = R_NEWS0 (ut64, total_refs);
	ModernClassWalk user = { &extract, strings_by_ref, total_refs, tmp_methods, library_url_ref, patch_wrapped_ref };
	ModernWalk w;
	modern_walk_init (&w, ctx, "modern classes", meta, req->num_clusters, ctx->num_base_objects + 1);
	w.alloc_handlers = modern_classes_alloc_handlers;
	w.fill_handlers = modern_classes_fill_handlers;
	w.on_string_fill = modern_classes_read_strings;
	w.user = &user;
	if (!modern_walk_run (&w, &s)) {
		goto fail;
	}
	// Uncompressed snapshots keep the string classes in the read-only data
	// image (Serializer::ReadOnlyObjectType), so their clusters carry no fill
	// records and modern_classes_read_strings never sees them. Load them from
	// the image before names are resolved; no-op for cws==4 (inline strings).
	if (ctx->iso_data && req->cluster_end > ctx->iso_data) {
		modern_load_rodata_strings (ctx, meta, req->num_clusters, ctx->iso_data, req->cluster_end - ctx->iso_data, strings_by_ref, NULL, total_refs);
	}
	modern_attach_methods (tmp_methods, &extract, patch_wrapped_ref);
	R_FREE (patch_wrapped_ref);
	modern_finalize_class_names (ctx, tmp_classes, strings_by_ref, total_refs);
	modern_finalize_class_libraries (tmp_classes, library_url_ref, strings_by_ref, total_refs);
	R_FREE (library_url_ref);
	if (r_list_length (tmp_classes) == 0) {
		goto fail;
	}
	while (!r_list_empty (tmp_classes)) {
		DartClassInfo *ci = (DartClassInfo *)r_list_pop_head (tmp_classes);
		r_list_append (class_list, ci);
	}
	modern_cluster_meta_free (meta, req->num_clusters);
	modern_free_strings (strings_by_ref, total_refs);
	free (class_by_ref);
	free (mint_values);
	free (mint_ok);
	r_list_free (tmp_classes);
	r_list_free (tmp_methods);
	return true;
fail:
	free (library_url_ref);
	free (patch_wrapped_ref);
	modern_cluster_meta_free (meta, req->num_clusters);
	modern_free_strings (strings_by_ref, total_refs);
	free (class_by_ref);
	free (mint_values);
	free (mint_ok);
	r_list_free (tmp_classes);
	r_list_free (tmp_methods);
	return false;
}

typedef struct {
	char **strings_by_ref;
	ut64 *class_name_ref;
	ut64 *library_name_ref;
	ut64 *patch_wrapped_ref;
	ut64 *function_name_ref;
	ut64 *function_owner_ref;
	ut64 *function_data_ref;
	ut64 *function_code_index;
	ut64 *closure_parent_ref;
	ut64 *code_owner_ref_by_index;
	int *code_owner_cid_by_index;
	// Signature recovery: FunctionType graph captured during the fill walk.
	ut64 *function_sig_ref; // function ref -> its FunctionType ref (signature)
	ut64 *ftype_result_ref; // FunctionType ref -> result_type object ref
	ut32 *ftype_packed; // FunctionType ref -> packed_parameter_counts
	ut64 *type_class_id; // Type ref -> declared class id (cid), 0 if absent
	HtUP *classname_ref_by_cid; // class cid -> class name string ref
	ut64 refs_count;
	ut64 itlen;
	ut64 next_code_index;
} ModernNameScanWalk;

static bool modern_name_scan_read_strings(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernNameScanWalk *u = (ModernNameScanWalk *)w->user;
	ut64 ref = m->start_ref;
	for (ut64 j = 0; j < m->count; j++, ref++) {
		char *value = NULL;
		if (!modern_read_cluster_string (s, &value)) {
			return false;
		}
		if (ref < u->refs_count) {
			free (u->strings_by_ref[ref]);
			u->strings_by_ref[ref] = value;
		} else {
			free (value);
		}
	}
	return true;
}

static bool modern_name_scan_read_class(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernNameScanWalk *u = (ModernNameScanWalk *)w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, m->cid);
	ut64 ref = m->start_ref;
	for (ut64 j = 0; j < m->count; j++, ref++) {
		ut64 name_ref = 0;
		ut32 class_id = 0;
		ut32 tmp32 = 0;
		for (int k = 0; k < spec.num_refs; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
			if (!k) {
				name_ref = rv;
			}
		}
		if (!cs_read_tagged32 (s, &class_id) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32) || !cs_read_tagged32 (s, &tmp32)) {
			return false;
		}
		const bool is_top_level = modern_class_is_top_level (w->ctx? w->ctx->layout: NULL, class_id);
		if (j < m->main_count || !is_top_level) {
			ut64 bitmap = 0;
			if (!cs_read_unsigned (s, &bitmap)) {
				return false;
			}
		}
		if (ref < u->refs_count) {
			u->class_name_ref[ref] = name_ref;
			// Map real class ids (not synthetic top-level ids) to their name so
			// a Type's declared class id can be resolved to a class name.
			if (!is_top_level && class_id && name_ref && name_ref < u->refs_count && u->classname_ref_by_cid && !ht_up_find (u->classname_ref_by_cid, class_id, NULL)) {
				ht_up_insert (u->classname_ref_by_cid, class_id, (void *) (uintptr_t)name_ref);
			}
		}
	}
	return true;
}

static bool modern_name_scan_read_function(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernNameScanWalk *u = (ModernNameScanWalk *)w->user;
	ut64 ref = m->start_ref;
	for (ut64 j = 0; j < m->count; j++, ref++) {
		ut64 name_ref = 0;
		ut64 owner_ref = 0;
		ut64 sig_ref = 0;
		ut64 data_ref = 0;
		ut64 code_index = 0;
		ut32 kind_tag = 0;
		if (!cs_read_ref_id (s, &name_ref) || !cs_read_ref_id (s, &owner_ref) || !cs_read_ref_id (s, &sig_ref) || !cs_read_ref_id (s, &data_ref) || !cs_read_unsigned (s, &code_index) || !cs_read_tagged32 (s, &kind_tag)) {
			return false;
		}
		if (ref < u->refs_count) {
			u->function_name_ref[ref] = name_ref;
			u->function_owner_ref[ref] = owner_ref;
			u->function_data_ref[ref] = data_ref;
			u->function_code_index[ref] = code_index? code_index - 1: UT64_MAX;
			u->function_sig_ref[ref] = sig_ref;
		}
	}
	return true;
}

// FunctionType::ReadFill: 6 refs (type_test_stub, hash, type_parameters,
// result_type, parameter_types, named_parameter_names) then uint8 flags +
// packed_parameter_counts + packed_type_parameter_counts. We keep result_type
// (for the return type) and packed_parameter_counts (for the arg count). Reads
// must match modern_get_fill_spec (DART_CID_FUNCTION_TYPE) to stay aligned.
static bool modern_name_scan_read_function_type(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernNameScanWalk *u = (ModernNameScanWalk *)w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, m->cid);
	ut64 ref = m->start_ref;
	for (ut64 j = 0; j < m->count; j++, ref++) {
		ut64 result_ref = 0;
		for (int k = 0; k < spec.num_refs; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
			// In this serialization the FunctionType pointer fields are
			// {type_test_stub, type_parameters, result_type, parameter_types,
			// named_parameter_names, ...}; result_type is at index 2.
			if (k == 2) {
				result_ref = rv;
			}
		}
		ut32 packed = 0;
		for (int k = 0; k < spec.scalar_count; k++) {
			if (k == 1) {
				if (!cs_read_tagged32 (s, &packed)) {
					return false;
				}
			} else if (!modern_skip_scalar (s, spec.scalars[k])) {
				return false;
			}
		}
		if (ref < u->refs_count) {
			u->ftype_result_ref[ref] = result_ref? result_ref: UT64_MAX;
			u->ftype_packed[ref] = packed;
		}
	}
	return true;
}

// Type::ReadFill: 3 refs then (legacy) ReadUnsigned (type_class_id) + uint8, or
// (3.x) a single packed flags word carrying the class id at bit 3. Capture the
// declared class id so a return/param Type can be mapped to a class name.
static bool modern_name_scan_read_type(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernNameScanWalk *u = (ModernNameScanWalk *)w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, m->cid);
	ut64 ref = m->start_ref;
	for (ut64 j = 0; j < m->count; j++, ref++) {
		for (int k = 0; k < spec.num_refs; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
		}
		ut64 cid = 0;
		for (int k = 0; k < spec.scalar_count; k++) {
			if (k == 0) {
				ut64 v = 0;
				if (!cs_read_unsigned (s, &v)) {
					return false;
				}
				cid = w->cids.legacy_format? v: ((v >> 3) & ((1U << 20) - 1));
			} else if (!modern_skip_scalar (s, spec.scalars[k])) {
				return false;
			}
		}
		if (ref < u->refs_count) {
			u->type_class_id[ref] = cid;
		}
	}
	return true;
}

// Which cluster allocated this ref: tells apart a regular function from an
// allocate stub (owner is a Class) or a type-test stub (owner is a type).
static int modern_name_scan_owner_cid(const ModernWalk *w, ut64 owner_ref) {
	if (!owner_ref) {
		return 0;
	}
	for (ut64 i = 0; i < w->num_clusters; i++) {
		const ModernClusterMeta *m = &w->meta[i];
		if (m->count && owner_ref >= m->start_ref && owner_ref < m->start_ref + m->count) {
			return m->cid;
		}
	}
	return 0;
}

static bool modern_name_scan_read_code(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernNameScanWalk *u = (ModernNameScanWalk *)w->user;
	const DartVerLayout *layout = w && w->ctx? w->ctx->layout: NULL;
	const int num_refs = layout && layout->code_refs > 0? layout->code_refs: 6;
	const int leading_refs = layout? layout->code_leading_refs: 0;
	ut64 tmp_ref = 0;
	for (int i = 0; i < leading_refs; i++) {
		if (!cs_read_ref_id (s, &tmp_ref)) {
			return false;
		}
	}
	for (ut64 j = 0; j < m->count; j++) {
		ut64 owner_ref = 0;
		ut64 slot = UT64_MAX;
		if (j < m->main_count) {
			if (layout && layout->code_has_text_offset) {
				ut64 text_offset_delta = 0;
				if (!cs_read_unsigned (s, &text_offset_delta)) {
					return false;
				}
			}
			ut64 payload = 0;
			if (!cs_read_unsigned (s, &payload)) {
				return false;
			}
			slot = u->next_code_index++;
			if (m->discarded_codes && m->discarded_codes[j]) {
				if (!cs_read_ref_id (s, &tmp_ref)) {
					return false;
				}
				continue;
			}
		}
		for (int k = 0; k < num_refs; k++) {
			if (!cs_read_ref_id (s, &tmp_ref)) {
				return false;
			}
			if (!k) {
				owner_ref = tmp_ref;
			}
		}
		if (slot != UT64_MAX && slot < u->itlen) {
			u->code_owner_ref_by_index[slot] = owner_ref;
			u->code_owner_cid_by_index[slot] = modern_name_scan_owner_cid (w, owner_ref);
		}
	}
	return true;
}

static bool modern_name_scan_read_closure_data(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernNameScanWalk *u = (ModernNameScanWalk *)w->user;
	ut64 ref = m->start_ref;
	for (ut64 j = 0; j < m->count; j++, ref++) {
		ut64 parent_function_ref = 0;
		ut64 closure_ref = 0;
		ut64 default_kind = 0;
		if (!cs_read_ref_id (s, &parent_function_ref) || !cs_read_ref_id (s, &closure_ref) || !cs_read_unsigned (s, &default_kind)) {
			return false;
		}
		if (ref < u->refs_count) {
			u->closure_parent_ref[ref] = parent_function_ref;
		}
	}
	return true;
}

static bool modern_name_scan_read_library(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernNameScanWalk *u = (ModernNameScanWalk *)w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, m->cid);
	ut64 ref = m->start_ref;
	for (ut64 j = 0; j < m->count; j++, ref++) {
		ut64 name_ref = 0;
		for (int k = 0; k < 10; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
			if (!k) {
				name_ref = rv;
			}
		}
		for (int k = 0; k < 4; k++) {
			if (!modern_skip_scalar (s, spec.scalars[k])) {
				return false;
			}
		}
		if (ref < u->refs_count) {
			u->library_name_ref[ref] = name_ref;
		}
	}
	return true;
}

static bool modern_name_scan_read_patch_class(ModernWalk *w, ClusterStream *s, const ModernClusterMeta *m) {
	ModernNameScanWalk *u = (ModernNameScanWalk *)w->user;
	const ModernFillSpec spec = modern_get_fill_spec (&w->cids, m->cid);
	ut64 ref = m->start_ref;
	for (ut64 j = 0; j < m->count; j++, ref++) {
		ut64 wrapped_ref = 0;
		for (int k = 0; k < spec.num_refs; k++) {
			ut64 rv = 0;
			if (!cs_read_ref_id (s, &rv)) {
				return false;
			}
			if (!k) {
				wrapped_ref = rv;
			}
		}
		if (ref < u->refs_count) {
			u->patch_wrapped_ref[ref] = wrapped_ref;
		}
	}
	return true;
}

static const ModernFillHandler modern_name_scan_fill_handlers[] = {
	{ DART_CID_CLASS, modern_name_scan_read_class },
	{ DART_CID_FUNCTION, modern_name_scan_read_function },
	{ DART_CID_FUNCTION_TYPE, modern_name_scan_read_function_type },
	{ DART_CID_TYPE, modern_name_scan_read_type },
	{ DART_CID_CODE, modern_name_scan_read_code },
	{ DART_CID_CLOSURE_DATA, modern_name_scan_read_closure_data },
	{ DART_CID_LIBRARY, modern_name_scan_read_library },
	{ DART_CID_PATCH_CLASS, modern_name_scan_read_patch_class },
	{ 0, NULL },
};

// Map a Dart type object ref to a single-token type name (no generics), used to
// spell return/receiver types. Builtins are recognised by their VM class id;
// user classes are looked up in the cid->name map built during the class fill.
static const char *modern_sig_type_name(const ModernNameScanWalk *u, const ModernCidCache *cids, ut64 ref) {
	if (!ref || ref >= u->refs_count) {
		return "dynamic";
	}
	if (u->ftype_result_ref[ref]) {
		// The referenced object is itself a FunctionType.
		return "Function";
	}
	ut64 cid = u->type_class_id[ref];
	if (!cid) {
		return "dynamic";
	}
	if (cid == (ut64)cids->one_byte_string || cid == (ut64)cids->two_byte_string || cid == (ut64)cids->string) {
		return "String";
	}
	if (cid == (ut64)cids->array || cid == (ut64)cids->immutable_array || cid == (ut64)cids->growable_array) {
		return "List";
	}
	if (cid == (ut64)cids->mint) {
		return "int";
	}
	if (cid == (ut64)cids->double_) {
		return "double";
	}
	if (cid == (ut64)cids->map || cid == (ut64)cids->const_map) {
		return "Map";
	}
	if (cid == (ut64)cids->set || cid == (ut64)cids->const_set) {
		return "Set";
	}
	if (u->classname_ref_by_cid) {
		ut64 name_ref = (ut64) (uintptr_t)ht_up_find (u->classname_ref_by_cid, cid, NULL);
		if (name_ref && name_ref < u->refs_count && R_STR_ISNOTEMPTY (u->strings_by_ref[name_ref])) {
			return u->strings_by_ref[name_ref];
		}
	}
	return "dynamic";
}

// The owner class name of a function, following PatchClass wrappers, or NULL
// when the owner is a library/function (top-level: no receiver).
static const char *modern_owner_class_name(const ModernNameScanWalk *u, ut64 owner_ref, int depth) {
	if (!owner_ref || owner_ref >= u->refs_count || depth > 8) {
		return NULL;
	}
	if (u->class_name_ref[owner_ref] && u->class_name_ref[owner_ref] < u->refs_count) {
		const char *n = u->strings_by_ref[u->class_name_ref[owner_ref]];
		// "::" is the synthetic top-level owner: not a real receiver class.
		if (R_STR_ISNOTEMPTY (n) && strcmp (n, "::")) {
			return n;
		}
		return NULL;
	}
	if (u->patch_wrapped_ref[owner_ref]) {
		return modern_owner_class_name (u, u->patch_wrapped_ref[owner_ref], depth + 1);
	}
	return NULL;
}

// Build "RET(T,T,...)" for a function ref. The first arg of an instance method
// is the receiver typed as the owner class; remaining positional params are
// emitted as "dynamic" (their types live in an Array cluster that is not always
// reachable). When the function has no FunctionType we still emit the receiver
// for a class-owned method. Returns NULL when nothing is known.
static char *modern_build_function_signature(const ModernNameScanWalk *u, const ModernCidCache *cids, const ModernRefNameMap *names, ut64 fref) {
	(void)names;
	if (fref >= u->refs_count) {
		return NULL;
	}
	const char *owner = modern_owner_class_name (u, u->function_owner_ref[fref], 0);
	ut64 sig = u->function_sig_ref[fref];
	bool have_ftype = sig && sig < u->refs_count && u->ftype_result_ref[sig];
	const char *ret = "dynamic";
	ut32 implicit = 0;
	ut32 fixed = 0;
	if (have_ftype) {
		ut64 result_ref = u->ftype_result_ref[sig];
		if (result_ref == UT64_MAX) {
			result_ref = 0;
		}
		ret = modern_sig_type_name (u, cids, result_ref);
		ut32 packed = u->ftype_packed[sig];
		implicit = packed & 1;
		fixed = (packed >> 2) & 0x3fff;
		if (fixed > 256) {
			fixed = 0;
		}
	} else if (R_STR_ISNOTEMPTY (owner)) {
		// No FunctionType: best-effort receiver-only prototype for an
		// instance method so `this` is still typed.
		implicit = 1;
		fixed = 1;
	} else {
		return NULL;
	}
	RStrBuf sb;
	r_strbuf_init (&sb);
	r_strbuf_append (&sb, R_STR_ISNOTEMPTY (ret)? ret: "dynamic");
	r_strbuf_append (&sb, "(");
	for (ut32 i = 0; i < fixed; i++) {
		if (i > 0) {
			r_strbuf_append (&sb, ",");
		}
		if (i < implicit && R_STR_ISNOTEMPTY (owner)) {
			r_strbuf_append (&sb, owner);
		} else {
			r_strbuf_append (&sb, "dynamic");
		}
	}
	r_strbuf_append (&sb, ")");
	const char *built = r_strbuf_get (&sb);
	char *out = built? strdup (built): NULL;
	r_strbuf_fini (&sb);
	return out;
}

bool modern_scan_names(DartCtx *ctx, ut64 cluster_start, ut64 cluster_end, ut64 num_clusters, ut64 itlen) {
	if (!modern_supported (ctx) || !itlen || cluster_start >= cluster_end) {
		return false;
	}
	ModernClusterMeta *meta = (ModernClusterMeta *)calloc ((size_t)num_clusters, sizeof (ModernClusterMeta));
	if (!meta) {
		return false;
	}
	const ut64 total_refs = ctx->num_base_objects + ctx->num_objects + 16;
	char **strings_by_ref = (char **)calloc ((size_t)total_refs, sizeof (char *));
	ut64 *class_name_ref = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	ut64 *library_name_ref = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	ut64 *patch_wrapped_ref = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	ut64 *function_name_ref = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	ut64 *function_owner_ref = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	ut64 *function_data_ref = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	ut64 *function_code_index = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	ut64 *closure_parent_ref = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	ut64 *code_owner_ref_by_index = (ut64 *)calloc ((size_t)itlen, sizeof (ut64));
	// Per-slot owner cid: used to distinguish Function/Class/AbstractType/null
	// owners so we can synthesize AllocateXStub / TypeStub / VMStub names
	// instead of letting the name_pool fallback shift every later entry.
	int *code_owner_cid_by_index = (int *)calloc ((size_t)itlen, sizeof (int));
	ut64 *function_sig_ref = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	ut64 *ftype_result_ref = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	ut32 *ftype_packed = (ut32 *)calloc ((size_t)total_refs, sizeof (ut32));
	ut64 *type_class_id = (ut64 *)calloc ((size_t)total_refs, sizeof (ut64));
	HtUP *classname_ref_by_cid = ht_up_new0 ();
	if (!strings_by_ref || !class_name_ref || !library_name_ref || !patch_wrapped_ref || !function_name_ref || !function_owner_ref || !function_data_ref || !function_code_index || !closure_parent_ref || !code_owner_ref_by_index || !code_owner_cid_by_index || !function_sig_ref || !ftype_result_ref || !ftype_packed || !type_class_id || !classname_ref_by_cid) {
		modern_cluster_meta_free (meta, num_clusters);
		modern_free_strings (strings_by_ref, total_refs);
		free (class_name_ref);
		free (library_name_ref);
		free (patch_wrapped_ref);
		free (function_name_ref);
		free (function_owner_ref);
		free (function_data_ref);
		free (function_code_index);
		free (closure_parent_ref);
		free (code_owner_ref_by_index);
		free (code_owner_cid_by_index);
		free (function_sig_ref);
		free (ftype_result_ref);
		free (ftype_packed);
		free (type_class_id);
		ht_up_free (classname_ref_by_cid);
		return false;
	}
	modern_load_vm_base_strings (ctx, strings_by_ref, NULL, total_refs);
	const ModernRefNameMap ref_names = {
		.strings_by_ref = strings_by_ref,
		.class_name_ref = class_name_ref,
		.library_name_ref = library_name_ref,
		.patch_wrapped_ref = patch_wrapped_ref,
		.function_name_ref = function_name_ref,
		.refs_count = total_refs,
};
	ClusterStream s = {
		.ctx = ctx,
		.cursor = cluster_start,
		.end = cluster_end,
};
	ModernNameScanWalk user = {
		.strings_by_ref = strings_by_ref,
		.class_name_ref = class_name_ref,
		.library_name_ref = library_name_ref,
		.patch_wrapped_ref = patch_wrapped_ref,
		.function_name_ref = function_name_ref,
		.function_owner_ref = function_owner_ref,
		.function_data_ref = function_data_ref,
		.function_code_index = function_code_index,
		.closure_parent_ref = closure_parent_ref,
		.code_owner_ref_by_index = code_owner_ref_by_index,
		.code_owner_cid_by_index = code_owner_cid_by_index,
		.function_sig_ref = function_sig_ref,
		.ftype_result_ref = ftype_result_ref,
		.ftype_packed = ftype_packed,
		.type_class_id = type_class_id,
		.classname_ref_by_cid = classname_ref_by_cid,
		.refs_count = total_refs,
		.itlen = itlen,
};
	ModernWalk w;
	modern_walk_init (&w, ctx, "modern scan", meta, num_clusters, ctx->num_base_objects + 1);
	w.fill_handlers = modern_name_scan_fill_handlers;
	w.on_string_fill = modern_name_scan_read_strings;
	w.user = &user;
	const int cid_class_v = w.cids.class_;
	const int cid_function_v = w.cids.function;
	if (!modern_walk_alloc (&w, &s)) {
		goto fail;
	}
	if (ctx->iso_data && cluster_end > ctx->iso_data) {
		modern_load_rodata_strings (ctx, meta, num_clusters, ctx->iso_data, cluster_end - ctx->iso_data, strings_by_ref, NULL, total_refs);
	}
	if (!ctx->name_by_code_index || ctx->name_by_code_index_count != itlen) {
		if (ctx->name_by_code_index) {
			for (ut64 i = 0; i < ctx->name_by_code_index_count; i++) {
				free (ctx->name_by_code_index[i]);
			}
			free (ctx->name_by_code_index);
		}
		ctx->name_by_code_index = (char **)calloc ((size_t)itlen, sizeof (char *));
		ctx->name_by_code_index_count = itlen;
	}
	if (!ctx->signature_by_code_index || ctx->signature_by_code_index_count != itlen) {
		if (ctx->signature_by_code_index) {
			for (ut64 i = 0; i < ctx->signature_by_code_index_count; i++) {
				free (ctx->signature_by_code_index[i]);
			}
			free (ctx->signature_by_code_index);
		}
		ctx->signature_by_code_index = (char **)calloc ((size_t)itlen, sizeof (char *));
		ctx->signature_by_code_index_count = ctx->signature_by_code_index? itlen: 0;
	}
	if (!ctx->owner_kind_by_code_index || ctx->owner_kind_by_code_index_count != itlen) {
		free (ctx->owner_kind_by_code_index);
		ctx->owner_kind_by_code_index = (ut8 *)calloc ((size_t)itlen, sizeof (ut8));
		ctx->owner_kind_by_code_index_count = itlen;
	} else {
		memset (ctx->owner_kind_by_code_index, 0, (size_t)itlen * sizeof (ut8));
	}
	w.keep_partial_fill = true;
	if (!modern_walk_fill (&w, &s)) {
		goto fail;
	}
	ut64 mapped = 0;
	// Cluster cids for abstract-type owners (Type/FunctionType/RecordType).
	// These live just past the Class/Function predefined cids; on Dart 3.8.x
	// they are 112/113/114 in the VM but in the snapshot cluster-cid space
	// they appear as modern_cid_function + N. Rather than hardcode, treat any
	// non-Class non-Function owner as a type-test-like stub.
	for (ut64 code_index = 0; code_index < itlen; code_index++) {
		ut64 owner_ref = code_owner_ref_by_index[code_index];
		int owner_cid = code_owner_cid_by_index[code_index];
		ut8 kind = DART_OWNER_UNKNOWN;
		char *full = NULL;
		if (owner_ref == 0) {
			// Code object with no owner in the cluster graph: these are
			// precompiled VM stubs (runtime helpers). Mark the slot so the
			// IT resolver doesn't burn a name-pool entry on it.
			kind = DART_OWNER_VM_STUB;
		} else if (owner_ref >= total_refs) {
			// Out of range, leave unknown.
		} else if (owner_cid == cid_function_v && function_name_ref[owner_ref]) {
			const char *method_name = function_name_ref[owner_ref] < total_refs? strings_by_ref[function_name_ref[owner_ref]]: NULL;
			ut64 data_ref = function_data_ref[owner_ref];
			if (data_ref < total_refs && closure_parent_ref[data_ref]) {
				method_name = "_anon_closure";
			}
			const char *owner_name = modern_resolve_ref_name (&ref_names, function_owner_ref[owner_ref], 0);
			full = modern_build_full_name (ctx, owner_name, method_name);
			kind = DART_OWNER_FUNCTION;
		} else if (owner_cid == cid_class_v) {
			// Allocate stub for a user class. Name it like blutter's
			// Allocate<ClassName>Stub so cross-tool diffs line up.
			const char *cls_name = class_name_ref[owner_ref] && class_name_ref[owner_ref] < total_refs
				? strings_by_ref[class_name_ref[owner_ref]]
				: NULL;
			if (R_STR_ISNOTEMPTY (cls_name)) {
				full = r_str_newf ("stub.Allocate%sStub", cls_name);
				if (full) {
					r_name_filter (full, 0);
				}
			}
			kind = DART_OWNER_CLASS;
		} else if (owner_cid > 0) {
			// Non-Function, non-Class owner: most commonly a Type or
			// FunctionType (type-test stub). Try to recover a readable name
			// via modern_resolve_ref_name (walks class_name/library_name
			// chains) and fall back to a generic tag.
			const char *t_name = modern_resolve_ref_name (&ref_names, owner_ref, 0);
			if (R_STR_ISNOTEMPTY (t_name)) {
				full = r_str_newf ("stub.TypeTest_%s", t_name);
				if (full) {
					r_name_filter (full, 0);
				}
			}
			kind = DART_OWNER_TYPE;
		}
		if (ctx->owner_kind_by_code_index && code_index < ctx->owner_kind_by_code_index_count) {
			ctx->owner_kind_by_code_index[code_index] = kind;
		}
		if (full) {
			modern_set_name_for_code_index (ctx, code_index, full);
		}
	}
	for (ut64 ref = 1; ref < total_refs; ref++) {
		if (!function_name_ref[ref] || function_code_index[ref] >= ctx->name_by_code_index_count) {
			continue;
		}
		ut64 ci = function_code_index[ref];
		if (ctx->name_by_code_index[ci]) {
			continue;
		}
		const char *method_name = function_name_ref[ref] < total_refs? strings_by_ref[function_name_ref[ref]]: NULL;
		ut64 data_ref = function_data_ref[ref];
		if (data_ref < total_refs && closure_parent_ref[data_ref]) {
			method_name = "_anon_closure";
		}
		const char *owner_name = modern_resolve_ref_name (&ref_names, function_owner_ref[ref], 0);
		char *full = modern_build_full_name (ctx, owner_name, method_name);
		modern_set_name_for_code_index (ctx, ci, full);
		if (ctx->owner_kind_by_code_index && ci < ctx->owner_kind_by_code_index_count) {
			ctx->owner_kind_by_code_index[ci] = DART_OWNER_FUNCTION;
		}
	}
	// Recover a Dart signature (return type + receiver + arg count) for every
	// function that has both a code index and a FunctionType signature ref.
	if (ctx->signature_by_code_index) {
		for (ut64 ref = 1; ref < total_refs; ref++) {
			ut64 ci = function_code_index[ref];
			if (!function_sig_ref[ref] || ci >= ctx->signature_by_code_index_count) {
				continue;
			}
			if (ctx->signature_by_code_index[ci]) {
				continue;
			}
			char *sig = modern_build_function_signature (&user, &w.cids, &ref_names, ref);
			if (sig) {
				ctx->signature_by_code_index[ci] = sig;
			}
		}
	}
	for (ut64 i = 0; i < ctx->name_by_code_index_count; i++) {
		if (R_STR_ISNOTEMPTY (ctx->name_by_code_index[i])) {
			mapped++;
		}
	}
	if (ctx->verbose > 0) {
		fprintf (stderr, "[r2flutter] modern cluster naming mapped=%" PRIu64 "\n", mapped);
	}
	modern_cluster_meta_free (meta, num_clusters);
	modern_free_strings (strings_by_ref, total_refs);
	free (class_name_ref);
	free (library_name_ref);
	free (patch_wrapped_ref);
	free (function_name_ref);
	free (function_owner_ref);
	free (function_data_ref);
	free (function_code_index);
	free (closure_parent_ref);
	free (code_owner_ref_by_index);
	free (code_owner_cid_by_index);
	free (function_sig_ref);
	free (ftype_result_ref);
	free (ftype_packed);
	free (type_class_id);
	ht_up_free (classname_ref_by_cid);
	return true;
fail:
	modern_cluster_meta_free (meta, num_clusters);
	modern_free_strings (strings_by_ref, total_refs);
	free (class_name_ref);
	free (library_name_ref);
	free (patch_wrapped_ref);
	free (function_name_ref);
	free (function_owner_ref);
	free (function_data_ref);
	free (function_code_index);
	free (closure_parent_ref);
	free (code_owner_ref_by_index);
	free (code_owner_cid_by_index);
	free (function_sig_ref);
	free (ftype_result_ref);
	free (ftype_packed);
	free (type_class_id);
	ht_up_free (classname_ref_by_cid);
	return false;
}
