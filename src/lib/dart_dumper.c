/* r2flutter - MIT - Copyright 2026 - pancake */

#include "../../include/r2flutter/dart_dumper.h"

R_VEC_TYPE(RVecDartOffset, ut64);

static bool vec_contains_offset(RVecDartOffset *list, ut64 off) {
	ut64 *p;
	R_VEC_FOREACH (list, p) {
		if (*p == off) {
			return true;
		}
	}
	return false;
}

static void collect_pool_offsets_from_fn(RCore *core, ut64 addr, RVecDartOffset *offsets) {
	if (!core || !offsets) {
		return;
	}
	r_strf_var (cmd, 128, "pdj 96 @ 0x%" PFMT64x, addr);
	char *s = r_core_cmd_str (core, cmd);
	if (!s) {
		return;
	}
	RJson *j = r_json_parse (s);
	if (!j) {
		free (s);
		return;
	}
	const RJson *ops = r_json_get (j, "ops");
	const RJson *arr = ops? ops: j;
	size_t i;
	for (i = 0;; i++) {
		const RJson *item = r_json_item (arr, i);
		if (!item) {
			break;
		}
		const char *opstr = r_json_get_str (item, "opstr");
		if (R_STR_ISEMPTY (opstr)) {
			opstr = r_json_get_str (item, "opcode");
		}
		if (R_STR_ISEMPTY (opstr)) {
			continue;
		}
		// search for pattern like: ldr x0, [x27, 0x123]; also match wX, qX
		const char *b = strstr (opstr, "[x27");
		if (!b) {
			continue;
		}
		const char *comma = strchr (b, ',');
		if (!comma) {
			continue;
		}
		const char *p = comma + 1;
		while (*p == ' ' || *p == '#') {
			p++;
		}
		const char *q = p;
		bool is_hex = r_str_startswith (p, "0x") || r_str_startswith (p, "0X");
		if (is_hex) {
			q = p + 2;
			while (isxdigit ((ut8)*q)) {
				q++;
			}
			if (q == p + 2) {
				continue;
			}
		} else {
			while (isdigit ((ut8)*q)) {
				q++;
			}
			if (q == p) {
				continue;
			}
		}
		ut64 val = strtoull (p, NULL, is_hex? 16: 10);
		if (!vec_contains_offset (offsets, val)) {
			RVecDartOffset_push_back (offsets, &val);
		}
	}
	r_json_free (j);
	free (s);
}

static void dump_pool_offsets_flags(DartApp *app, RStrBuf *sb, bool quiet) {
	if (!app || !app->core || !app->functions) {
		return;
	}
	if (!app->dctx.verbose) {
		if (!quiet) {
			r_strbuf_append (sb, "# PP offset scan skipped by default; use xrefs/analysis for pool-slot refs\n");
		}
		return;
	}
	RVecDartOffset offsets;
	RVecDartOffset_init (&offsets);
	DartFunction *fn;
	R_VEC_FOREACH (app->functions, fn) {
		if (fn->name && r_str_startswith (fn->name, "sym.imp.")) {
			continue;
		}
		collect_pool_offsets_from_fn (app->core, fn->addr, &offsets);
	}
	ut64 *offp;
	R_VEC_FOREACH (&offsets, offp) {
		r_strbuf_appendf (sb, "f pp.off_0x%" PFMT64x "=PP+0x%" PFMT64x "\n", (uint64_t)*offp, (uint64_t)*offp);
		if (!quiet) {
			r_strbuf_appendf (sb, "'@PP+0x%" PFMT64x "'CC pool_entry_%" PFMT64x "\n", (uint64_t)*offp, (uint64_t)*offp);
		}
	}
	RVecDartOffset_fini (&offsets);
}

// Build a "method.xxx" flag name, avoiding double "method." prefix
static char *make_method_flagname(const char *name) {
	char *safe = strdup (name);
	r_name_filter (safe, 0);
	if (r_str_startswith (safe, "method.")) {
		return safe;
	}
	char *flagname = r_str_newf ("method.%s", safe);
	free (safe);
	return flagname;
}

// Flag and function names are unique in r2: setting an existing flag name
// moves it, so a later function sharing a Dart name (e.g. several
// Native._anon_closure) would steal it from the first one. Suffix repeated
// names with the entry address.
static char *make_unique_method_flagname(HtPP *seen, const char *name, ut64 addr) {
	char *flagname = make_method_flagname (name);
	bool found = false;
	ut64 owner = (ut64) (size_t)ht_pp_find (seen, flagname, &found);
	if (found && owner != addr) {
		char *unique = r_str_newf ("%s.0x%" PFMT64x, flagname, addr);
		free (flagname);
		return unique;
	}
	ht_pp_insert (seen, flagname, (void *) (size_t)addr);
	return flagname;
}

static void method_flagname_free(HtUPKv *kv) {
	free (kv->value);
}

// Map each function address to its unique method.* name, in app order.
static HtUP *method_flagnames(DartApp *app) {
	HtUP *names = ht_up_new (NULL, method_flagname_free, NULL);
	HtPP *seen = ht_pp_new0 ();
	DartFunction *fn;
	R_VEC_FOREACH (app->functions, fn) {
		if (fn->name && !ht_up_find (names, fn->addr, NULL)) {
			ht_up_insert (names, fn->addr, make_unique_method_flagname (seen, fn->name, fn->addr));
		}
	}
	ht_pp_free (seen);
	return names;
}

// Give each analyzed function its Dart name: r2's `af` prefers flags in the
// symbols space (e.g. Mach-O sym.func.*) over the method.* flags set here.
static RAnalFunction *classified_function(RCore *core, const DartFunction *fn) {
	RAnalFunction *fcn = r_anal_get_function_at (core->anal, fn->addr);
#if R2_ABIVERSION >= 212
	if (fcn && !fcn->origin && fn->origin != UT8_MAX) {
		fcn->origin = fn->origin;
	}
#endif
#if R2_ABIVERSION >= 213
	if (fcn && !fcn->module && !fcn->object && R_STR_ISNOTEMPTY (fn->module)) {
		r_anal_function_set_owner (fcn, fn->module, fn->object);
	}
#endif
	return fcn;
}

void dart_dumper_name_functions(DartApp *app) {
	if (!app || !app->core || !app->functions) {
		return;
	}
	HtUP *names = method_flagnames (app);
	DartFunction *fn;
	R_VEC_FOREACH (app->functions, fn) {
		RAnalFunction *fcn = classified_function (app->core, fn);
		const char *name = fcn? ht_up_find (names, fn->addr, NULL): NULL;
		if (name && strcmp (fcn->name, name)) {
			r_anal_function_rename (fcn, name);
		}
	}
	ht_up_free (names);
}

static void dump_func_r2(RStrBuf *sb, HtPP *seen, const DartFunction *fn, bool quiet) {
	char *flagname = make_unique_method_flagname (seen, fn->name, fn->addr);
	r_strbuf_appendf (sb, "f %s = 0x%" PFMT64x "\n", flagname, (uint64_t)fn->addr);
	if (!quiet) {
		r_strbuf_appendf (sb, "'@0x%" PFMT64x "'CC %s\n", (uint64_t)fn->addr, fn->name);
	}
	free (flagname);
}

char *dart_dumper_dump_r2(DartApp *app) {
	RStrBuf *sb = r_strbuf_new ("");
	const bool quiet = app && app->dctx.quiet;

	if (!quiet) {
		r_strbuf_append (sb, "# create flags for libraries, classes and methods\n");
	}
	r_strbuf_append (sb, "e emu.str=true\n");
	r_strbuf_appendf (sb, "f app.base = 0x%" PFMT64x "\n", (uint64_t)app->base_addr);
	r_strbuf_appendf (sb, "f app.heap_base = 0x%" PFMT64x "\n", (uint64_t)app->heap_base);

	if (app->functions) {
		HtPP *seen = ht_pp_new0 ();
		DartFunction *fn;
		R_VEC_FOREACH (app->functions, fn) {
			if (!fn->name) {
				continue;
			}
			dump_func_r2 (sb, seen, fn, quiet);
		}
		ht_pp_free (seen);
	}

	r_strbuf_append (sb, "dr x27=`e anal.gp`\n");
	r_strbuf_append (sb, "'f PP=x27\n");

	dump_pool_offsets_flags (app, sb, quiet);

	return r_strbuf_drain (sb);
}

static int dump_funcs_limit(const DartApp *app) {
	return app->dctx.dump_fns_limit? app->dctx.dump_fns_limit: -1;
}

static char *drain_trimmed_strbuf(RStrBuf *sb) {
	char *out = r_strbuf_drain (sb);
	size_t len = strlen (out);
	if (len > 0 && out[len - 1] == '\n') {
		out[len - 1] = '\0';
	}
	return out;
}

static void dump_func_json(PJ *pj, const DartFunction *fn) {
	pj_o (pj);
	pj_kn (pj, "addr", fn->addr);
	pj_ks (pj, "name", fn->name);
	if (fn->size) {
		pj_kn (pj, "size", fn->size);
	}
	if (R_STR_ISNOTEMPTY (fn->signature)) {
		pj_ks (pj, "signature", fn->signature);
	}
	pj_end (pj);
}

static void dump_func_text(RStrBuf *sb, const DartFunction *fn) {
	r_strbuf_appendf (sb, "0x%" PFMT64x " %s\n", (uint64_t)fn->addr, fn->name);
}

char *dart_dumper_dump_funcs(DartApp *app, int fmt) {
	if (!app || !app->functions || RVecDartFunction_length (app->functions) == 0) {
		return fmt == 'j'? strdup ("[]"): strdup ("");
	}

	DartFunction *fn;
	int count = 0;
	int limit = dump_funcs_limit (app);

	if (fmt == 'j') {
		PJ *pj = pj_new ();
		pj_a (pj);
		R_VEC_FOREACH (app->functions, fn) {
			if (!fn->name) {
				continue;
			}
			if (limit > 0 && count >= limit) {
				break;
			}
			dump_func_json (pj, fn);
			count++;
		}
		pj_end (pj);
		return pj_drain (pj);
	}

	RStrBuf *sb = r_strbuf_new ("");
	HtPP *seen = ht_pp_new0 ();
	R_VEC_FOREACH (app->functions, fn) {
		if (!fn->name) {
			continue;
		}
		if (limit > 0 && count >= limit) {
			break;
		}
		if (fmt == 'r') {
			dump_func_r2 (sb, seen, fn, app->dctx.quiet);
		} else {
			dump_func_text (sb, fn);
		}
		count++;
	}
	ht_pp_free (seen);
	return drain_trimmed_strbuf (sb);
}

// Map a single Dart type token to a C-ish spelling radare2's `afs` accepts.
static void dart_type_to_c(RStrBuf *sb, const char *tok) {
	if (R_STR_ISEMPTY (tok) || !strcmp (tok, "dynamic")) {
		r_strbuf_append (sb, "void *");
	} else if (!strcmp (tok, "void")) {
		r_strbuf_append (sb, "void");
	} else if (!strcmp (tok, "int")) {
		r_strbuf_append (sb, "int64_t");
	} else if (!strcmp (tok, "double")) {
		r_strbuf_append (sb, "double");
	} else if (!strcmp (tok, "bool")) {
		r_strbuf_append (sb, "bool");
	} else if (!strcmp (tok, "String")) {
		r_strbuf_append (sb, "char *");
	} else {
		// Object / user-class type: an opaque pointer named after the class.
		char *safe = strdup (tok);
		r_name_filter (safe, 0);
		r_strbuf_appendf (sb, "%s *", R_STR_ISNOTEMPTY (safe)? safe: "void");
		free (safe);
	}
}

// Turn a recovered Dart signature "RET(T,T,...)" into a radare2 `afs` prototype
// for the already filtered function name `name` and return it, or NULL if the
// signature is not in that canonical form.
static char *dart_signature_to_afs_proto(const char *name, const char *sig) {
	if (R_STR_ISEMPTY (sig) || strchr (sig, ' ') || strchr (sig, '=')) {
		return NULL; // not our canonical "RET(T,...)" form
	}
	const char *lp = strchr (sig, '(');
	if (!lp) {
		return NULL;
	}
	char *ret = r_str_ndup (sig, (int) (lp - sig));
	if (R_STR_ISEMPTY (ret)) {
		free (ret);
		return NULL;
	}
	char *inside = strdup (lp + 1);
	char *rp = strrchr (inside, ')');
	if (rp) {
		*rp = '\0';
	}
	RStrBuf *sb = r_strbuf_new ("");
	dart_type_to_c (sb, ret);
	r_strbuf_appendf (sb, " %s(", name);
	int argc = 0;
	if (R_STR_ISNOTEMPTY (inside)) {
		RList *args = r_str_split_list (inside, ",", 0);
		RListIter *it;
		char *a;
		r_list_foreach (args, it, a) {
			if (argc > 0) {
				r_strbuf_append (sb, ", ");
			}
			dart_type_to_c (sb, r_str_trim_head_ro (a));
			// The first parameter of an instance method is the receiver.
			if (argc == 0) {
				r_strbuf_append (sb, " this");
			} else {
				r_strbuf_appendf (sb, " arg%d", argc);
			}
			argc++;
		}
		r_list_free (args);
	}
	r_strbuf_append (sb, ")");
	free (ret);
	free (inside);
	return r_strbuf_drain (sb);
}

// Same scan as is_type() in radare2's libr/anal/type.c.
static char *dart_parsed_type_kind(char *s) {
	char *p;
	if ((p = strstr (s, "=type")) || (p = strstr (s, "=struct")) || (p = strstr (s, "=union")) ||
		(p = strstr (s, "=enum")) || (p = strstr (s, "=typedef")) || (p = strstr (s, "=func"))) {
		return p;
	}
	return NULL;
}

// `afs` stores a prototype with r_anal_save_parsed_type, which first calls
// r_anal_remove_parsed_type for every type the parsed C declares. When that type
// already exists, the removal r_type_del()s it and then sorts and scans the
// whole type database for leftover subkeys. For these prototypes r_type_del has
// already removed every key, so the scan finds nothing, but it cost
// O(types log types) for every repeated name (anonymous closures, and names the
// C parser shortens at ':' such as `dyn:call` -> `call`), making the signature
// pass quadratic. Deleting those types here first, with the parser `afs` uses,
// lets `afs` take its early return and leaves the same type database.
static void dart_types_predelete(RAnal *anal, const char *proto) {
	Sdb *tdb = anal->sdb_types;
	if (!tdb) {
		return;
	}
	char *code = r_str_newf ("%s;", proto);
	char *err = NULL;
	char *parsed = r_anal_cparse (anal, code, &err);
	free (code);
	free (err);
	if (!parsed) {
		return;
	}
	char *cur = parsed;
	while ((cur = dart_parsed_type_kind (cur))) {
		char *name = cur++;
		*name = 0;
		while (name > parsed && *(name - 1) != '\n') {
			name--;
		}
		if (sdb_const_get (tdb, name, 0)) {
			r_type_del (tdb, name);
		}
	}
	free (parsed);
}

static bool dart_flag_found_cb(RFlagItem *fi, void *user) {
	(void)fi;
	*(bool *)user = true;
	return false;
}

// With anal.trycatch enabled every `af` scans all flags twice looking for
// try.<addr>.catch/filter handler flags. -AAA creates flags for every Dart
// method, string and pool reference, so across tens of thousands of functions
// those scans dominated the pass. When no try.* flag exists the scans cannot
// find a handler, so disabling the option for the pass changes nothing else.
bool dart_core_trycatch_suspend(RCore *core) {
	const bool prev = r_config_get_b (core->config, "anal.trycatch");
	if (prev) {
		bool found = false;
		r_flag_foreach_prefix (core->flags, "try.", 4, dart_flag_found_cb, &found);
		if (!found) {
			r_config_set_b (core->config, "anal.trycatch", false);
		}
	}
	return prev;
}

void dart_core_trycatch_restore(RCore *core, bool prev) {
	r_config_set_b (core->config, "anal.trycatch", prev);
}

static int dart_fn_addr_desc(const void *a, const void *b) {
	const DartFunction *fa = *(const DartFunction *const *)a;
	const DartFunction *fb = *(const DartFunction *const *)b;
	if (fa->addr < fb->addr) {
		return 1;
	}
	if (fa->addr > fb->addr) {
		return -1;
	}
	return 0;
}

// Define a function at `addr` if needed and set its recovered signature so that
// `afsj`/`afcrj` report real parameter and return types. Functions are analysed
// in descending address order: a Dart function whose analysis overruns into the
// next one then stops at the already-defined higher function instead of merging.
void dart_dumper_apply_signatures(DartApp *app) {
	if (!app || !app->core || !app->functions) {
		return;
	}
	RCore *core = app->core;
	size_t total = RVecDartFunction_length (app->functions);
	if (!total) {
		return;
	}
	DartFunction **order = (DartFunction **)malloc (total * sizeof (DartFunction *));
	if (!order) {
		return;
	}
	size_t n = 0;
	DartFunction *fn;
	R_VEC_FOREACH (app->functions, fn) {
		if (fn->addr && R_STR_ISNOTEMPTY (fn->signature)) {
			order[n++] = fn;
		}
	}
	qsort (order, n, sizeof (DartFunction *), dart_fn_addr_desc);
	HtUP *names = method_flagnames (app);
	// Keep the analysis local to each function start; the surrounding pass owns
	// broader discovery. String ESIL emulation is very slow and irrelevant to
	// prototypes, so disable it for the duration of this pass.
	// Variable recovery, call-following and jump tables are not needed for the
	// prototypes either, and var recovery alone is about half of this `af` cost.
	int prev_hasnext = r_config_get_i (core->config, "anal.hasnext");
	int prev_emustr = r_config_get_i (core->config, "emu.str");
	bool prev_calls = r_config_get_b (core->config, "anal.calls");
	bool prev_vars = r_config_get_b (core->config, "anal.vars");
	bool prev_jmptbl = r_config_get_b (core->config, "anal.jmp.tbl");
	r_config_set_i (core->config, "anal.hasnext", 0);
	r_config_set_i (core->config, "emu.str", 0);
	r_config_set_b (core->config, "anal.calls", false);
	r_config_set_b (core->config, "anal.vars", false);
	r_config_set_b (core->config, "anal.jmp.tbl", false);
	const bool prev_trycatch = dart_core_trycatch_suspend (core);
	for (size_t i = 0; i < n; i++) {
		fn = order[i];
		const char *flagname = ht_up_find (names, fn->addr, NULL);
		char *name = strdup (flagname? flagname: "fcn");
		r_name_filter (name, 0);
		if (R_STR_ISEMPTY (name)) {
			free (name);
			name = strdup ("fcn");
		}
		char *proto = dart_signature_to_afs_proto (name, fn->signature);
		if (!proto) {
			free (name);
			continue;
		}
		if (!r_anal_get_function_at (core->anal, fn->addr)) {
			r_core_cmdf (core, "af @ 0x%" PFMT64x, fn->addr);
		}
		if (r_anal_get_function_at (core->anal, fn->addr)) {
			dart_types_predelete (core->anal, proto);
			r_core_cmdf (core, "\"afs %s\" @ 0x%" PFMT64x, proto, fn->addr);
		}
		free (proto);
		free (name);
	}
	r_config_set_i (core->config, "anal.hasnext", prev_hasnext);
	r_config_set_i (core->config, "emu.str", prev_emustr);
	r_config_set_b (core->config, "anal.calls", prev_calls);
	r_config_set_b (core->config, "anal.vars", prev_vars);
	r_config_set_b (core->config, "anal.jmp.tbl", prev_jmptbl);
	dart_core_trycatch_restore (core, prev_trycatch);
	ht_up_free (names);
	free (order);
}

void dart_dumper_apply_to_core(DartApp *app, bool apply_signatures) {
	if (!app || !app->core) {
		return;
	}
	RCore *core = app->core;

	r_flag_set (core->flags, "app.base", app->base_addr, 0);
	if (app->heap_base) {
		r_flag_set (core->flags, "app.heap_base", app->heap_base, 0);
	}

	if (app->functions) {
		HtUP *names = method_flagnames (app);
		DartFunction *fn;
		R_VEC_FOREACH (app->functions, fn) {
			const char *flagname = ht_up_find (names, fn->addr, NULL);
			if (!fn->name || !flagname) {
				continue;
			}
			if (!apply_signatures && (fn->origin || R_STR_ISNOTEMPTY (fn->module))) {
				classified_function (core, fn);
			}
			r_flag_set (core->flags, flagname, fn->addr, fn->size);
			r_meta_set_string (core->anal, R_META_TYPE_COMMENT, fn->addr, fn->name);
		}
		ht_up_free (names);
	}

	r_core_cmd0 (core, "e emu.str=true");
	// Applying signatures forces analysis (af) of every typed function, which is
	// slow on a large snapshot; only do it at the deepest level (-AAA). Lighter
	// consumers (e.g. the reflow decompiler) read per-function signatures from
	// the fast `-fj` dump instead.
	if (apply_signatures) {
		dart_dumper_apply_signatures (app);
	}
}
