/*
 * The chernobog_* IDC function table.
 *
 * The interpreter table is process-wide; every entry point resolves the Host
 * bound to IDA's current database context and fails closed when none exists.
 * All functions run on the calling thread without EXTFUN_SAFE because they
 * reach Hex-Rays, the IDB, and the per-database rax session.
 *
 * Failures are reported through return values rather than IDC exceptions so a
 * script can branch on them: numeric entry points return 0/-1, address-valued
 * ones return BADADDR, and string-valued ones return "".
 */
#include "idc_api.h"

#include "../common/warn_off.h"
#include <hexrays.hpp>
#include <expr.hpp>
#include <auto.hpp>
#include <funcs.hpp>
#include <kernwin.hpp>
#include <loader.hpp>
#include <name.hpp>
#include <pro.h>
#include "../common/warn_on.h"

#include "component_registry.h"
#include "idc_entry.h"
#include "runtime_settings.h"
#include "../deobf/deobf_main.h"
#include "../deobf/analysis/arch_utils.h"
#include "../deobf/analysis/pattern_match.h"
#include "../deobf/analysis/mba_diagnostics.hpp"
#include "../deobf/handlers/hikari_cfg.h"
#include "../deobf/handlers/global_const.h"
#include "../deobf/handlers/indirect_branch.h"
#include "../deobf/handlers/native_opaque.h"
#include "../deobf/rules/rule_registry.h"
#include "../deobf/rules/rule_verifier.h"
#include "../hybrid/evidence.hpp"
#include "../hybrid/evidence_view.hpp"
#include "../hybrid/hybrid_config.hpp"
#include "../hybrid/program_model.hpp"
#include "../hybrid/rax_loader.hpp"
#include "../hybrid/session.hpp"
#include "../hybrid/z3_bridge.hpp"
#include "../hybrid/solver_inspection.hpp"
#include "../symbolic/ida/views.hpp"
#include "../trace/ida/desk.hpp"
#include "../vm/ida_regions.hpp"
#include "../vm/warbird/ida.hpp"
#include "../vm/ida_native_trace.hpp"
#include "../ida_analysis/early_hexrays.hpp"
#include "../ida_analysis/native_engine.hpp"
#include "../ida_analysis/x86_analysis.hpp"
#include "../ida_analysis/x86_stream.hpp"

#include <chernobog/build_provenance.hpp>

#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace chernobog::idc
{
namespace
{

//--------------------------------------------------------------------------
// Host registry
//--------------------------------------------------------------------------
std::map<int64_t, Host *> &hosts()
{
    static std::map<int64_t, Host *> registry;
    return registry;
}

// The bound host for IDA's current database. Every entry point goes through
// this, so an IDC call issued while another IDB is active resolves to that
// IDB's plugmod or to nothing at all.
Host *current_host()
{
    const int64_t database_id = int64_t(get_dbctx_id());
    if (database_id < 0)
        return nullptr;
    const auto found = hosts().find(database_id);
    return found == hosts().end() ? nullptr : found->second;
}

// A host whose Hex-Rays lifecycle is installed. Deferred activation is
// retried here so a script that runs before ui_ready_to_run still works.
Host *ready_host()
{
    Host *host = current_host();
    if (host == nullptr)
        return nullptr;
    if (!host->hexrays_ready() && !host->ensure_activated())
        return nullptr;
    return host;
}

//--------------------------------------------------------------------------
// idc_value_t helpers
//--------------------------------------------------------------------------
void make_object(idc_value_t *r) { idcv_object(r); }

void set_num(idc_value_t *obj, const char *key, sval_t value)
{
    const idc_value_t entry(value);
    set_idcv_attr(obj, key, entry);
}

void set_u64(idc_value_t *obj, const char *key, uint64_t value)
{
    // sval_t is 64-bit in every supported build, so an address or counter
    // round-trips exactly; IDC prints it with %a/%x as usual.
    set_num(obj, key, sval_t(value));
}

void set_size(idc_value_t *obj, const char *key, size_t value) { set_num(obj, key, sval_t(value)); }

void set_bool(idc_value_t *obj, const char *key, bool value) { set_num(obj, key, value ? 1 : 0); }

void set_str(idc_value_t *obj, const char *key, const char *value)
{
    const idc_value_t entry(value != nullptr ? value : "");
    set_idcv_attr(obj, key, entry);
}

//--------------------------------------------------------------------------
// Argument helpers
//--------------------------------------------------------------------------
ea_t arg_ea(const idc_value_t &value) { return ea_t(value.num); }

// IDA converts declared arguments to the requested type, but reading qstr() on
// a value that is not VT_STR would reinterpret the union. Convert defensively
// and treat an unconvertible argument as empty.
qstring arg_string(const idc_value_t &value)
{
    if (value.vtype == VT_STR)
        return value.qstr();
    idc_value_t converted(value);
    if (idcv_string(&converted) != eOk || converted.vtype != VT_STR)
        return qstring();
    return converted.qstr();
}

// Option values arrive unconverted so that a number keeps its numeric type.
// IDC's own number-to-string conversion produces the *character* with that
// code, which is never what `chernobog_set_option("rax_runs", 4)` means, so
// format numbers here instead. Addresses need base-16 text because their
// consumers parse with str2ea(), whose default radix is processor-defined.
qstring arg_option_value(const idc_value_t &value, bool hexadecimal)
{
    qstring text;
    switch (value.vtype)
    {
    case VT_LONG:
        if (hexadecimal)
            text.sprnt("0x%llX", (unsigned long long)value.num);
        else
            text.sprnt("%lld", (long long)value.num);
        return text;
    case VT_INT64:
        if (hexadecimal)
            text.sprnt("0x%llX", (unsigned long long)value.i64);
        else
            text.sprnt("%lld", (long long)value.i64);
        return text;
    default:
        return arg_string(value);
    }
}

// Resolve any address inside a function to its entry, matching how the popup
// actions and the batch probes interpret their targets.
ea_t resolve_function(const idc_value_t &value)
{
    const ea_t address = arg_ea(value);
    if (address == BADADDR)
        return BADADDR;
    return get_func_start(address);
}

//--------------------------------------------------------------------------
// Obfuscation flag names
//--------------------------------------------------------------------------
#define CHERNOBOG_IDC_OBF_FLAGS(X)                                                                 \
    X(flattened, OBF_FLATTENED)                                                                    \
    X(bogus_cf, OBF_BOGUS_CF)                                                                      \
    X(string_enc, OBF_STRING_ENC)                                                                  \
    X(const_enc, OBF_CONST_ENC)                                                                    \
    X(indirect_br, OBF_INDIRECT_BR)                                                                \
    X(substitution, OBF_SUBSTITUTION)                                                              \
    X(split_blocks, OBF_SPLIT_BLOCKS)                                                              \
    X(func_wrapper, OBF_FUNC_WRAPPER)                                                              \
    X(identity_call, OBF_IDENTITY_CALL)                                                            \
    X(stack_string, OBF_STACK_STRING)                                                              \
    X(savedregs, OBF_SAVEDREGS)                                                                    \
    X(objc_obfusc, OBF_OBJC_OBFUSC)                                                                \
    X(global_const, OBF_GLOBAL_CONST)                                                              \
    X(ptr_indirect, OBF_PTR_INDIRECT)                                                              \
    X(mba_complex, OBF_MBA_COMPLEX)                                                                \
    X(chain_ops, OBF_CHAIN_OPS)                                                                    \
    X(opaque_jump, OBF_OPAQUE_JUMP)                                                                \
    X(const_obfusc, OBF_CONST_OBFUSC)                                                              \
    X(indirect_call, OBF_INDIRECT_CALL)                                                            \
    X(vm_mba, OBF_VM_MBA)                                                                          \
    X(select_chain, OBF_SELECT_CHAIN)

qstring obfuscation_names(uint32_t mask)
{
    qstring names;
#define X(name, flag)                                                                              \
    if ((mask & uint32_t(flag)) != 0)                                                              \
    {                                                                                              \
        if (!names.empty())                                                                        \
            names.append(',');                                                                     \
        names.append(#name);                                                                       \
    }
    CHERNOBOG_IDC_OBF_FLAGS(X)
#undef X
    return names;
}

void fill_obfuscation_object(idc_value_t *r, ea_t function_ea, uint32_t mask)
{
    make_object(r);
    set_u64(r, "ea", uint64_t(function_ea));
    set_num(r, "mask", sval_t(mask));
    set_str(r, "names", obfuscation_names(mask).c_str());
    set_bool(r, "any", mask != OBF_NONE);
#define X(name, flag) set_bool(r, #name, (mask & uint32_t(flag)) != 0);
    CHERNOBOG_IDC_OBF_FLAGS(X)
#undef X
}

//--------------------------------------------------------------------------
// Option table
//
// Chernobog's runtime policy is environment-driven throughout. The short
// aliases below cover every documented knob a script is likely to drive; any
// CHERNOBOG_-prefixed variable is also accepted verbatim so options added
// later need no change here.
//--------------------------------------------------------------------------
struct option_alias_t
{
    const char *alias;
    const char *variable;
    // True when a numeric value must be rendered as base-16 text because the
    // consumer parses it with str2ea() rather than a fixed-radix reader.
    bool address_valued;
    const char *summary;
};

const option_alias_t option_aliases[] = {
    {"auto", "CHERNOBOG_AUTO", false,
     "Emulate and deobfuscate every function submitted to Hex-Rays"},
    {"verbose", "CHERNOBOG_VERBOSE", false, "Verbose logging"},
    {"debug", "CHERNOBOG_DEBUG", false, "File-based debug logging (macOS/Linux)"},
    {"reset", "CHERNOBOG_RESET", false, "Clear the decompiler cache on activation"},
    {"disable", "CHERNOBOG_DISABLE", false,
     "Disable transformations, retaining the plugin lifecycle"},
    {"max_funcsize_kb", "CHERNOBOG_MAX_FUNCSIZE_KB", false,
     "Hex-Rays function-size ceiling in KiB for this process"},
    {"ida_analysis", "CHERNOBOG_IDA_ANALYSIS", false, "Native IDA analysis enrichment"},
    {"early_hexrays", "CHERNOBOG_IDA_EARLY_HEXRAYS", false,
     "Early flowchart/codegen/preoptimized passes"},
    {"hikari_cfg", "CHERNOBOG_HIKARI_CFG", false,
     "Hikari ARM64 dispatch recovery (1 annotate, 2 also patch)"},
    {"native_opaque", "CHERNOBOG_NATIVE_OPAQUE", false,
     "Pre-lifting ARM64 opaque predicate resolution"},
    {"patch_branches", "CHERNOBOG_PATCH_BRANCHES", false,
     "Compatibility setting; optimized-IR tail targets remain unpatched"},
    {"writable_const", "CHERNOBOG_WRITABLE_CONST", false,
     "Writable scalar constant inlining tier (1 or 2)"},
    {"stack_alias_objects", "CHERNOBOG_STACK_ALIAS_OBJECTS", false,
     "Assume calls access only the frame objects passed to them (opt-in)"},
    {"dead_global_stores", "CHERNOBOG_DEAD_GLOBAL_STORES", false,
     "Remove dead stores to auto-named writable scalars"},
    {"mba_affine", "CHERNOBOG_MBA_AFFINE", false, "Exact-Z3 affine MBA reconstruction"},
    {"mba_backend", "CHERNOBOG_MBA_BACKEND", false,
     "MBA synthesis backend: auto, cobra, or legacy"},
    {"inline_forwarders", "CHERNOBOG_INLINE_FORWARDERS", false,
     "Inline bounded native forwarding adapters (default enabled)"},
    {"mba_smt", "CHERNOBOG_MBA_SMT", false,
     "Bounded cross-block semantic MBA synthesis (default enabled)"},
    {"trace_priority", "CHERNOBOG_TRACE_PRIORITY", false,
     "What semantic MBA synthesis examines first: observed, disagreements, or off"},
    {"trace_priority_deterministic", "CHERNOBOG_TRACE_PRIORITY_DETERMINISTIC", false,
     "Make this order independent of time and of earlier decompilations"},
    {"vm", "CHERNOBOG_VM", false, "VM-family detection and rewriting"},
    {"vm_z3", "CHERNOBOG_VM_Z3", false, "Exact-Z3 VM residual simplification"},
    {"vm_carrier_pool", "CHERNOBOG_VM_CARRIER_POOL", false, "VM carrier constants"},
    {"rax", "CHERNOBOG_RAX_ENABLED", false, "rax exploratory emulation"},
    {"rax_runs", "CHERNOBOG_RAX_EXPLORE_RUNS", false, "Concrete runs per exploration (1..32)"},
    {"rax_max_insns", "CHERNOBOG_RAX_MAX_INSNS", false, "Instruction budget per concrete run"},
    {"rax_timeout_ms", "CHERNOBOG_RAX_TIMEOUT_MS", false, "Wall-clock budget per concrete run"},
    {"rax_log_level", "CHERNOBOG_RAX_LOG_LEVEL", false, "0 quiet, 1 summary, 2 trace"},
    {"rax_poll_ms", "CHERNOBOG_RAX_POLL_MS", false, "Completion polling interval"},
    {"rax_static", "CHERNOBOG_RAX_STATIC", false, "Static decode observations"},
    {"rax_smir", "CHERNOBOG_RAX_SMIR", false, "SMIR effect observations"},
    {"rax_runtime_strings", "CHERNOBOG_RAX_RUNTIME_STRINGS", false,
     "Consensus runtime string witnesses"},
    {"rax_apply_analysis", "CHERNOBOG_RAX_APPLY_ANALYSIS", false,
     "Materialize rax evidence into the IDB"},
    {"rax_min_dynamic_runs", "CHERNOBOG_RAX_MIN_DYNAMIC_RUNS", false,
     "Runs required before dynamic xrefs/types are applied"},
    {"rax_set_noret", "CHERNOBOG_RAX_SET_NORET", false,
     "Opt in to setting FUNC_NORET from evidence"},
    {"rax_switch", "CHERNOBOG_RAX_SWITCH", false,
     "Opt in to observed-target custom switch metadata"},
    {"rax_opaque", "CHERNOBOG_RAX_OPAQUE", false,
     "Opt in to observed-only opaque predicate comments"},
    {"rax_batch_ea", "CHERNOBOG_RAX_BATCH_EA", true,
     "Target for the 0x524158 batch plugin argument"},
    {"cff_batch_ea", "CHERNOBOG_CFF_BATCH_EA", true,
     "Target for the 0x434646 batch plugin argument"},
};

bool is_chernobog_variable(const char *name)
{
    static const char prefix[] = "CHERNOBOG_";
    return name != nullptr && strncmp(name, prefix, sizeof(prefix) - 1) == 0 &&
           name[sizeof(prefix) - 1] != '\0';
}

bool ends_with_address_suffix(const char *name)
{
    static const char suffix[] = "_EA";
    const size_t length = name != nullptr ? strlen(name) : 0;
    return length >= sizeof(suffix) - 1 && strieq(name + length - (sizeof(suffix) - 1), suffix);
}

// An alias, or a CHERNOBOG_-prefixed variable used verbatim. Returns nullptr
// for anything else so a typo cannot silently create an unrelated variable.
// `address_valued` reports how a numeric value should be rendered; a verbatim
// variable is treated as address-valued when its name ends in _EA.
const char *resolve_option(const char *name, bool *address_valued = nullptr)
{
    if (address_valued != nullptr)
        *address_valued = false;
    if (name == nullptr || name[0] == '\0')
        return nullptr;
    for (const option_alias_t &option : option_aliases)
    {
        if (strieq(option.alias, name) || strieq(option.variable, name))
        {
            if (address_valued != nullptr)
                *address_valued = option.address_valued;
            return option.variable;
        }
    }
    if (!is_chernobog_variable(name))
        return nullptr;
    if (address_valued != nullptr)
        *address_valued = ends_with_address_suffix(name);
    return name;
}

bool option_is_true(const char *variable)
{
    qstring value;
    return qgetenv(variable, &value) && !value.empty() && value != "0" &&
           !strieq(value.c_str(), "false") && !strieq(value.c_str(), "no") &&
           !strieq(value.c_str(), "off");
}

//--------------------------------------------------------------------------
// Hex-Rays helpers
//--------------------------------------------------------------------------
// Uncached microcode at a chosen maturity. Analysis-only entry points use
// this so they never disturb the decompiler cache or the ctree pipeline.
std::unique_ptr<mba_t> generate_microcode(ea_t function_ea, mba_maturity_t maturity, qstring *error)
{
    hexrays_failure_t failure;
    std::unique_ptr<mba_t> mba(
        gen_microcode(decomp_ranges_t(function_ea), &failure, nullptr, DECOMP_NO_CACHE, maturity));
    if (mba == nullptr && error != nullptr)
        *error = failure.desc();
    return mba;
}

bool decompile_text(ea_t function_ea, qstring *out)
{
    func_t *function = get_func(function_ea);
    if (function == nullptr)
        return false;
    hexrays_failure_t failure;
    // Caller specialization edits the tree. A cached cfunc may be displayed in
    // another widget, so text queries must own a separate decompilation too.
    cfuncptr_t cfunc = decompile(function, &failure, DECOMP_NO_CACHE);
    if (cfunc == nullptr)
    {
        msg("[chernobog][idc] Decompilation of %a failed: %s\n", function_ea,
            failure.desc().c_str());
        return false;
    }
    chernobog_simplify_mba_calls(cfunc);
    qstring_printer_t printer(cfunc, *out, false);
    cfunc->print_func(printer);
    return true;
}

//--------------------------------------------------------------------------
// chernobog_version() -> string
//--------------------------------------------------------------------------
error_t idaapi idc_version(idc_value_t *, idc_value_t *r)
{
    qstring text;
    text.sprnt("chernobog %s%s (source %s, IDA SDK %s, rax %.12s)", build_provenance::revision,
               streq(build_provenance::dirty, "1") ? "-dirty" : "",
               build_provenance::source_fingerprint, build_provenance::ida_sdk,
               build_provenance::rax_revision);
    r->set_string(text);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_status() -> object
//--------------------------------------------------------------------------
error_t idaapi idc_status(idc_value_t *, idc_value_t *r)
{
    Host *host = current_host();
    make_object(r);

    set_str(r, "revision", build_provenance::revision);
    set_bool(r, "dirty", streq(build_provenance::dirty, "1"));
    set_str(r, "source", build_provenance::source_fingerprint);
    set_str(r, "sdk", build_provenance::ida_sdk);
    set_str(r, "rax_revision", build_provenance::rax_revision);

    set_bool(r, "loaded", host != nullptr);
    set_num(r, "database_id", sval_t(get_dbctx_id()));
    set_bool(r, "hexrays", host != nullptr && host->hexrays_ready());
    set_bool(r, "components", host != nullptr && host->components_ready());
    set_size(r, "component_count", component_registry_t::get_count());
    // Not "auto": IDC reserves that word, so `status.auto` would not parse.
    set_bool(r, "auto_mode", host != nullptr && host->auto_mode());
    set_bool(r, "disabled", host != nullptr && host->transformations_disabled());
    set_bool(r, "verbose", deobf::verbose_enabled());

    const hybrid::HybridConfig rax = hybrid::hybrid_load_config();
    set_bool(r, "rax_enabled", rax.enabled);
    set_bool(r, "rax_available", hybrid::rax_available());
    set_str(r, "rax_unavailable_reason", hybrid::rax_unavailable_reason());
    set_num(r, "rax_runs", sval_t(rax.explore_runs));
    set_u64(r, "rax_max_insns", rax.max_insns);
    set_u64(r, "rax_timeout_ms", rax.timeout_ms);
    set_num(r, "rax_log_level", sval_t(rax.log_level));

    set_num(r, "hikari_cfg_mode", sval_t(hikari_cfg_handler_t::mode()));
    set_num(r, "native_opaque_mode", sval_t(native_opaque_handler_t::mode()));

    const rules::RuleRegistry &registry = rules::RuleRegistry::instance();
    set_size(r, "rule_count", registry.rule_count());
    set_size(r, "pattern_count", registry.pattern_count());

    set_bool(r, "arm64", arch::is_arm64());
    set_bool(r, "x86_64", arch::is_x86_64());
    set_size(r, "idc_functions", function_count());
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_activate() -> long
//--------------------------------------------------------------------------
error_t idaapi idc_activate(idc_value_t *, idc_value_t *r)
{
    Host *host = current_host();
    r->set_long(host != nullptr && host->ensure_activated() ? 1 : 0);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_get_option(name) -> string
//--------------------------------------------------------------------------
error_t idaapi idc_get_option(idc_value_t *argv, idc_value_t *r)
{
    const qstring name = arg_string(argv[0]);
    const char *variable = resolve_option(name.c_str());
    qstring value;
    if (variable != nullptr)
        qgetenv(variable, &value);
    r->set_string(value);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_set_option(name, value) -> long
//
// Declared variadic so the value keeps its IDC type: a converted VT_STR
// argument would turn the number 4 into the character with code 4.
//--------------------------------------------------------------------------
error_t idaapi idc_set_option(idc_value_t *argv, idc_value_t *r)
{
    const sval_t argument_count = r->num;
    if (argument_count < 2)
    {
        msg("[chernobog][idc] chernobog_set_option(name, value) needs two "
            "arguments\n");
        r->set_long(0);
        return eOk;
    }

    const qstring name = arg_string(argv[0]);
    bool address_valued = false;
    const char *variable = resolve_option(name.c_str(), &address_valued);
    if (variable == nullptr)
    {
        msg("[chernobog][idc] Unknown option '%s'; use an alias from "
            "chernobog_list_options() or a CHERNOBOG_-prefixed variable\n",
            name.c_str());
        r->set_long(0);
        return eOk;
    }

    const qstring value = arg_option_value(argv[1], address_valued);
    r->set_long(set_runtime_option(variable, value.c_str()) ? 1 : 0);
    return eOk;
}

error_t idaapi idc_settings(idc_value_t *, idc_value_t *r)
{
    if (ready_host() == nullptr)
    {
        r->set_long(0);
        return eOk;
    }
    r->set_long(runtime_settings::show(get_widget_vdui(get_current_widget())) ? 1 : 0);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_list_options() -> string
//--------------------------------------------------------------------------
error_t idaapi idc_list_options(idc_value_t *, idc_value_t *r)
{
    qstring text;
    for (const option_alias_t &option : option_aliases)
    {
        qstring value;
        qgetenv(option.variable, &value);
        text.cat_sprnt("%-22s %-34s %-12s %s\n", option.alias, option.variable,
                       value.empty() ? "<unset>" : value.c_str(), option.summary);
    }
    r->set_string(text);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_obf_names(mask) -> string
//--------------------------------------------------------------------------
error_t idaapi idc_obf_names(idc_value_t *argv, idc_value_t *r)
{
    r->set_string(obfuscation_names(uint32_t(argv[0].num)));
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_detect(ea) -> object
//
// Analysis only: uncached LOCOPT microcode, no mutation components, no
// decompiler cache entry.
//--------------------------------------------------------------------------
error_t idaapi idc_detect(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    if (ready_host() == nullptr || function_ea == BADADDR)
    {
        fill_obfuscation_object(r, function_ea, OBF_NONE);
        set_bool(r, "ok", false);
        set_str(r, "error",
                function_ea == BADADDR ? "no function at the given address"
                                       : "Hex-Rays is not available");
        return eOk;
    }

    qstring error;
    const std::unique_ptr<mba_t> mba = generate_microcode(function_ea, MMAT_LOCOPT, &error);
    if (mba == nullptr)
    {
        fill_obfuscation_object(r, function_ea, OBF_NONE);
        set_bool(r, "ok", false);
        set_str(r, "error", error.c_str());
        msg("[chernobog][idc] Microcode generation failed at %a: %s\n", function_ea, error.c_str());
        return eOk;
    }

    const uint32_t mask = chernobog_t::detect_obfuscations(mba.get());
    fill_obfuscation_object(r, function_ea, mask);
    set_bool(r, "ok", true);
    set_str(r, "error", "");
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_analyze(ea) -> long
//
// The Ctrl+Shift+A action: decompiles and prints the candidate report.
//--------------------------------------------------------------------------
error_t idaapi idc_analyze(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    if (ready_host() == nullptr || function_ea == BADADDR)
    {
        r->set_long(-1);
        return eOk;
    }
    chernobog_t::analyze_function(function_ea);
    r->set_long(1);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_detect_flatten(ea) -> object
//
// The 0x434646 (ASCII "CFF") batch probe, callable without an environment
// variable or a plugin argument.
//--------------------------------------------------------------------------
void fill_flatten_object(idc_value_t *r, ea_t function_ea, bool ok, bool detected,
                         const pattern_match::flatten_info_t &info, const char *error)
{
    make_object(r);
    set_u64(r, "ea", uint64_t(function_ea));
    set_bool(r, "ok", ok);
    set_str(r, "error", error);
    set_bool(r, "detected", detected);
    set_num(r, "kind", sval_t(info.kind));
    set_num(r, "dispatcher_block", sval_t(info.dispatcher_block));
    set_num(r, "switch_block", sval_t(info.switch_block));
    set_num(r, "loop_entry_block", sval_t(info.loop_entry_block));
    set_num(r, "loop_end_block", sval_t(info.loop_end_block));
    set_size(r, "case_count", info.case_count);
    set_size(r, "returning_target_count", info.returning_target_count);
    set_size(r, "direct_return_target_count", info.direct_return_target_count);
    set_size(r, "return_frontier_count", info.return_frontier_count);
    set_size(r, "dispatcher_block_count", info.dispatcher_blocks.size());
    set_size(r, "state_count", info.state_to_block.size());
    set_num(r, "confidence_score", sval_t(info.confidence_score));
}

error_t idaapi idc_detect_flatten(idc_value_t *argv, idc_value_t *r)
{
    const pattern_match::flatten_info_t empty;
    const ea_t function_ea = resolve_function(argv[0]);
    if (ready_host() == nullptr || function_ea == BADADDR)
    {
        fill_flatten_object(r, function_ea, false, false, empty,
                            function_ea == BADADDR ? "no function at the given address"
                                                   : "Hex-Rays is not available");
        return eOk;
    }

    qstring error;
    const std::unique_ptr<mba_t> mba = generate_microcode(function_ea, MMAT_LOCOPT, &error);
    if (mba == nullptr)
    {
        fill_flatten_object(r, function_ea, false, false, empty, error.c_str());
        return eOk;
    }

    pattern_match::flatten_info_t info;
    const bool detected = pattern_match::detect_flatten_pattern(mba.get(), &info);
    fill_flatten_object(r, function_ea, true, detected, info, "");
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_deobfuscate(ea) -> long
//
// Exactly the Ctrl+Shift+D action, without a pseudocode widget.
//--------------------------------------------------------------------------
error_t idaapi idc_deobfuscate(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    if (ready_host() == nullptr || function_ea == BADADDR)
    {
        r->set_long(0);
        return eOk;
    }
    chernobog_request_function_deobfuscation(function_ea);
    chernobog_t::deobfuscate_function(function_ea);
    r->set_long(1);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_deobfuscate_text(ea) -> string
//
// One-call orchestration primitive: admit the function, drop its tracking so
// the optimizer pipeline runs again, decompile without the cache, and return
// the resulting pseudocode.
//--------------------------------------------------------------------------
error_t idaapi idc_deobfuscate_text(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    if (ready_host() == nullptr || function_ea == BADADDR)
    {
        r->set_string("");
        return eOk;
    }

    chernobog_request_function_deobfuscation(function_ea);
    chernobog_clear_function_tracking(function_ea);

    qstring text;
    if (!decompile_text(function_ea, &text))
    {
        r->set_string("");
        return eOk;
    }
    r->set_string(text);
    return eOk;
}

error_t idaapi idc_deep_deobfuscate(idc_value_t *argv, idc_value_t *r)
{
    const auto ea = resolve_function(argv[0]);
    r->set_long(ready_host() != nullptr && ea != BADADDR && chernobog_deep_deobfuscate(ea) ? 1 : 0);
    return eOk;
}

error_t idaapi idc_deep_deobfuscate_text(idc_value_t *argv, idc_value_t *r)
{
    const auto ea = resolve_function(argv[0]);
    qstring text;
    if (ready_host() != nullptr && ea != BADADDR)
        chernobog_deep_deobfuscate(ea, &text);
    r->set_string(text);
    return eOk;
}

error_t idaapi idc_mba_smt_stats(idc_value_t *argv, idc_value_t *r)
{
    r->set_string(chernobog_mba_smt_statistics(resolve_function(argv[0])));
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_decompile(ea) -> string
//--------------------------------------------------------------------------
error_t idaapi idc_decompile(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    qstring text;
    if (ready_host() == nullptr || function_ea == BADADDR || !decompile_text(function_ea, &text))
    {
        r->set_string("");
        return eOk;
    }
    r->set_string(text);
    return eOk;
}

//--------------------------------------------------------------------------
// Bounded database sweep shared by the range and whole-database entry points
//--------------------------------------------------------------------------
void deobfuscate_range(ea_t start, ea_t end, idc_value_t *r)
{
    make_object(r);
    set_bool(r, "ok", true);
    set_u64(r, "start", uint64_t(start));
    set_u64(r, "end", uint64_t(end));
    set_size(r, "considered", 0);
    set_size(r, "processed", 0);
    set_bool(r, "cancelled", false);

    size_t considered = 0;
    size_t processed = 0;
    size_t cancelled = 0;

    const size_t function_count = get_func_qty();
    for (size_t index = 0; index < function_count; ++index)
    {
        func_t *function = getn_func(index);
        if (function == nullptr || (function->flags & FUNC_TAIL) != 0)
            continue;
        if (function->start_ea < start || function->start_ea >= end)
            continue;
        ++considered;

        if (user_cancelled())
        {
            cancelled = 1;
            break;
        }

        const ea_t function_ea = function->start_ea;
        chernobog_request_function_deobfuscation(function_ea);
        chernobog_clear_function_tracking(function_ea);
        chernobog_t::deobfuscate_function(function_ea);
        ++processed;
    }

    set_size(r, "considered", considered);
    set_size(r, "processed", processed);
    set_bool(r, "cancelled", cancelled != 0);
    msg("[chernobog][idc] Deobfuscated %zu of %zu functions in %a..%a%s\n", processed, considered,
        start, end, cancelled != 0 ? " (cancelled)" : "");
}

void empty_sweep_object(idc_value_t *r, ea_t start, ea_t end)
{
    make_object(r);
    set_bool(r, "ok", false);
    set_u64(r, "start", uint64_t(start));
    set_u64(r, "end", uint64_t(end));
    set_size(r, "considered", 0);
    set_size(r, "processed", 0);
    set_bool(r, "cancelled", false);
}

//--------------------------------------------------------------------------
// chernobog_deobfuscate_range(start, end) -> object
//--------------------------------------------------------------------------
error_t idaapi idc_deobfuscate_range(idc_value_t *argv, idc_value_t *r)
{
    const ea_t start = arg_ea(argv[0]);
    const ea_t end = arg_ea(argv[1]);
    if (ready_host() == nullptr)
    {
        empty_sweep_object(r, start, end);
        return eOk;
    }
    deobfuscate_range(start, end, r);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_deobfuscate_all() -> object
//--------------------------------------------------------------------------
error_t idaapi idc_deobfuscate_all(idc_value_t *, idc_value_t *r)
{
    if (ready_host() == nullptr)
    {
        empty_sweep_object(r, 0, BADADDR);
        return eOk;
    }
    deobfuscate_range(0, BADADDR, r);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_request(ea) -> long
//
// Admit one function without decompiling it now. The next decompilation --
// interactive, scripted, or automatic -- runs the full pipeline for it.
//--------------------------------------------------------------------------
error_t idaapi idc_request(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    if (function_ea == BADADDR)
    {
        r->set_long(0);
        return eOk;
    }
    chernobog_request_function_deobfuscation(function_ea);
    r->set_long(1);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_enabled_for(ea) -> long
//--------------------------------------------------------------------------
error_t idaapi idc_enabled_for(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    r->set_long(
        function_ea != BADADDR && chernobog_function_deobfuscation_enabled(function_ea) ? 1 : 0);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_pending(ea) -> long
//--------------------------------------------------------------------------
error_t idaapi idc_pending(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    r->set_long(
        function_ea != BADADDR && chernobog_function_requires_deobfuscation(function_ea) ? 1 : 0);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_clear_function(ea) -> long
//--------------------------------------------------------------------------
error_t idaapi idc_clear_function(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    if (function_ea == BADADDR)
    {
        r->set_long(0);
        return eOk;
    }
    chernobog_clear_function_tracking(function_ea);
    hybrid::Session *session = current_host() != nullptr ? current_host()->rax_session() : nullptr;
    if (session != nullptr)
        session->invalidate_function(uint64_t(function_ea));
    r->set_long(1);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_clear_all() -> long
//--------------------------------------------------------------------------
error_t idaapi idc_clear_all(idc_value_t *, idc_value_t *r)
{
    r->set_long(clear_runtime_state() ? 1 : 0);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_clear_cache() -> long
//--------------------------------------------------------------------------
error_t idaapi idc_clear_cache(idc_value_t *, idc_value_t *r)
{
    if (ready_host() == nullptr)
    {
        r->set_long(0);
        return eOk;
    }
    clear_cached_cfuncs();
    r->set_long(1);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_hikari_cfg() -> object
//--------------------------------------------------------------------------
error_t idaapi idc_hikari_cfg(idc_value_t *, idc_value_t *r)
{
    make_object(r);
    hikari_cfg_stats_t stats;
    Host *host = current_host();
    const bool ran = host != nullptr && host->run_hikari_cfg(&stats);
    set_bool(r, "ran", ran);
    set_num(r, "mode", sval_t(hikari_cfg_handler_t::mode()));
    set_num(r, "root_state_slots", sval_t(stats.root_state_slots));
    set_num(r, "terminal_indirect_branches", sval_t(stats.terminal_indirect_branches));
    set_num(r, "recovered_dispatchers", sval_t(stats.recovered_dispatchers));
    set_num(r, "patched_dispatchers", sval_t(stats.patched_dispatchers));
    set_num(r, "reachable_functions", sval_t(stats.reachable_functions));
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_native_opaque() -> object
//--------------------------------------------------------------------------
error_t idaapi idc_native_opaque(idc_value_t *, idc_value_t *r)
{
    make_object(r);
    native_opaque_stats_t stats;
    Host *host = current_host();
    const bool ran = host != nullptr && host->run_native_opaque(&stats);
    set_bool(r, "ran", ran);
    set_num(r, "mode", sval_t(native_opaque_handler_t::mode()));
    set_num(r, "functions_scanned", sval_t(stats.functions_scanned));
    set_num(r, "blocks_scanned", sval_t(stats.blocks_scanned));
    set_num(r, "conditional_branches", sval_t(stats.conditional_branches));
    set_num(r, "predicates_proved", sval_t(stats.predicates_proved));
    set_num(r, "branches_patched", sval_t(stats.branches_patched));
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_native_analysis() -> object
//
// Re-runs the one-shot native enrichment engine and reports its cumulative
// per-database counters.
//--------------------------------------------------------------------------
error_t native_stats_result(idc_value_t *r, bool run_analysis)
{
    Host *host = current_host();
    ida_analysis::NativeAnalysisEngine *engine =
        host != nullptr ? host->native_analysis_engine() : nullptr;
    const bool enabled = engine != nullptr && engine->enabled();
    if (enabled && run_analysis)
        engine->on_autoanalysis_complete();

    const ida_analysis::NativeAnalysisStats fallback;
    const ida_analysis::NativeAnalysisStats &stats = engine != nullptr ? engine->stats() : fallback;

    make_object(r);
    set_bool(r, "ran", enabled && run_analysis);
    set_bool(r, "enabled", enabled);
    set_size(r, "redundant_prefixes", stats.redundant_prefixes);
    set_size(r, "get_pc_gadgets", stats.get_pc_gadgets);
    set_size(r, "push_return_targets", stats.push_return_targets);
    set_size(r, "zero_register_branches", stats.zero_register_branches);
    set_size(r, "opposite_branch_pairs", stats.opposite_branch_pairs);
    set_size(r, "entry_predicates", stats.entry_predicates);
    set_size(r, "known_flag_branches", stats.known_flag_branches);
    set_size(r, "indirect_targets", stats.indirect_targets);
    set_size(r, "gaps_retyped", stats.gaps_retyped);
    set_size(r, "get_pc_tail_extensions", stats.get_pc_tail_extensions);
    set_size(r, "orphan_functions", stats.orphan_functions);
    set_size(r, "extended_functions", stats.extended_functions);
    set_size(r, "outlined_wrappers", stats.outlined_wrappers);
    set_size(r, "post_scan_heads", stats.post_scan_heads);
    set_size(r, "post_scan_functions", stats.post_scan_functions);
    set_bool(r, "post_scan_truncated", stats.post_scan_truncated);
    set_size(r, "direct_jump_decode_attempts", stats.direct_jump_decode_attempts);
    set_size(r, "direct_jump_targets_decoded", stats.direct_jump_targets_decoded);
    set_size(r, "direct_jump_heads_reanalyzed", stats.direct_jump_heads_reanalyzed);
    set_size(r, "function_updates_scoped", stats.function_updates_scoped);
    set_size(r, "function_updates_global", stats.function_updates_global);
    set_size(r, "proof_revalidation_calls", stats.proof_revalidation_calls);
    set_size(r, "proof_revalidation_checks", stats.proof_revalidation_checks);
    set_size(r, "proof_revalidation_skipped", stats.proof_revalidation_skipped);
    set_size(r, "proof_metadata_reuses", stats.proof_metadata_reuses);
    set_size(r, "item_topology_invalidations", stats.item_topology_invalidations);
    set_bool(r, "direct_jump_decode_truncated", stats.direct_jump_decode_truncated);
    return eOk;
}

error_t idaapi idc_native_analysis(idc_value_t *, idc_value_t *r)
{
    return native_stats_result(r, true);
}

error_t idaapi idc_native_stats(idc_value_t *, idc_value_t *r)
{
    return native_stats_result(r, false);
}

//--------------------------------------------------------------------------
// chernobog_early_stats() -> object
//--------------------------------------------------------------------------
error_t idaapi idc_early_stats(idc_value_t *, idc_value_t *r)
{
    Host *host = current_host();
    ida_analysis::EarlyHexRaysAnalysis *early =
        host != nullptr ? host->early_hexrays_analysis() : nullptr;
    const ida_analysis::EarlyHexRaysStats fallback;
    const ida_analysis::EarlyHexRaysStats &stats = early != nullptr ? early->stats() : fallback;

    make_object(r);
    set_bool(r, "available", early != nullptr);
    set_bool(r, "enabled", early != nullptr && early->enabled());
    set_size(r, "flowchart_edges", stats.flowchart_edges);
    set_size(r, "codegen_returns", stats.codegen_returns);
    set_size(r, "codegen_setcc", stats.codegen_setcc);
    set_size(r, "codegen_cmov", stats.codegen_cmov);
    set_size(r, "codegen_cmov_memory", stats.codegen_cmov_memory);
    set_size(r, "generated_gotos", stats.generated_gotos);
    set_size(r, "folded_instructions", stats.folded_instructions);
    set_size(r, "character_operands", stats.character_operands);
    set_size(r, "bounded_skips", stats.bounded_skips);
    return eOk;
}

//--------------------------------------------------------------------------
// rax exploratory emulation
//--------------------------------------------------------------------------
const char *ensure_result_name(hybrid::EnsureExploredResult result)
{
    switch (result)
    {
    case hybrid::EnsureExploredResult::ALREADY_FRESH:
        return "already_fresh";
    case hybrid::EnsureExploredResult::EXPLORED:
        return "explored";
    case hybrid::EnsureExploredResult::DISABLED:
        return "disabled";
    case hybrid::EnsureExploredResult::UNAVAILABLE:
        return "unavailable";
    case hybrid::EnsureExploredResult::CANCELLED:
        return "cancelled";
    case hybrid::EnsureExploredResult::FAILED:
        return "failed";
    }
    return "unknown";
}

const char *arch_name(hybrid::HybridArch value)
{
    switch (value)
    {
    case hybrid::HybridArch::UNSUPPORTED:
        return "unsupported";
    case hybrid::HybridArch::X86_16:
        return "x86_16";
    case hybrid::HybridArch::X86_32:
        return "x86_32";
    case hybrid::HybridArch::X86_64:
        return "x86_64";
    case hybrid::HybridArch::ARM64:
        return "arm64";
    case hybrid::HybridArch::ARM32:
        return "arm32";
    case hybrid::HybridArch::RISCV64:
        return "riscv64";
    case hybrid::HybridArch::CORTEX_M:
        return "cortex_m";
    case hybrid::HybridArch::HEXAGON:
        return "hexagon";
    }
    return "unknown";
}

const char *edge_kind_name(hybrid::ExecEdge::Kind kind)
{
    switch (kind)
    {
    case hybrid::ExecEdge::Kind::Unknown:
        return "unknown";
    case hybrid::ExecEdge::Kind::Call:
        return "call";
    case hybrid::ExecEdge::Kind::Jump:
        return "jump";
    case hybrid::ExecEdge::Kind::Return:
        return "return";
    }
    return "unknown";
}

hybrid::Session *current_session()
{
    Host *host = current_host();
    return host != nullptr ? host->rax_session() : nullptr;
}

//--------------------------------------------------------------------------
// chernobog_rax_explore(ea) -> long
//
// The bounded, synchronous prerequisite the deobfuscation pipeline uses. It
// reuses exact fresh evidence, waits for a matching in-flight job, or
// explores only this function; it never sweeps the database.
//--------------------------------------------------------------------------
error_t idaapi idc_rax_explore(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    hybrid::Session *session = ready_host() != nullptr ? current_session() : nullptr;
    if (session == nullptr || function_ea == BADADDR)
    {
        r->set_long(sval_t(hybrid::EnsureExploredResult::UNAVAILABLE));
        return eOk;
    }
    const hybrid::EnsureExploredResult result = session->ensure_explored(uint64_t(function_ea));
    r->set_long(sval_t(result));
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_rax_result_name(code) -> string
//--------------------------------------------------------------------------
error_t idaapi idc_rax_result_name(idc_value_t *argv, idc_value_t *r)
{
    r->set_string(ensure_result_name(hybrid::EnsureExploredResult(uint8_t(argv[0].num))));
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_rax_fresh(ea) -> long
//--------------------------------------------------------------------------
error_t idaapi idc_rax_fresh(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    r->set_long(function_ea != BADADDR &&
                        hybrid::hybrid_current_evidence_is_fresh(uint64_t(function_ea))
                    ? 1
                    : 0);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_rax_show() -> long
//--------------------------------------------------------------------------
error_t idaapi idc_rax_show(idc_value_t *, idc_value_t *r)
{
    hybrid::Session *session = current_session();
    if (session == nullptr)
    {
        r->set_long(0);
        return eOk;
    }
    session->show_last(nullptr);
    r->set_long(1);
    return eOk;
}

error_t idaapi idc_evidence_view(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    hybrid::Session *session = current_session();
    const auto source = session ? session->evidence() : nullptr;
    if (!source || function_ea == BADADDR || source->scope.function_start != uint64_t(function_ea))
    {
        r->set_string("{\"schema\":1,\"available\":false,\"fresh\":false}");
        return eOk;
    }
    const auto view = hybrid::project_evidence_view(*source);
    const auto revision = hybrid::hybrid_evidence_snapshot_revision(source);
    const auto json = hybrid::evidence_view_json(
        *source, view, revision != 0 && hybrid::hybrid_evidence_snapshot_is_fresh(source),
        int64_t(get_dbctx_id()), revision);
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_solver_evidence(idc_value_t *argv, idc_value_t *r)
{
    const auto json = hybrid::solver_inspection_json(uint64_t(resolve_function(argv[0])));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_regions(idc_value_t *argv, idc_value_t *r)
{
    const auto json = vm::inspect_regions(uint64_t(resolve_function(argv[0])));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_summaries(idc_value_t *argv, idc_value_t *r)
{
    const auto json = vm::inspect_regions(uint64_t(resolve_function(argv[0])), true);
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace(idc_value_t *argv, idc_value_t *r)
{
    const auto json =
        vm::trace_native_region(uint64_t(resolve_function(argv[0])), uint64_t(argv[1].num));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_candidate(idc_value_t *argv, idc_value_t *r)
{
    const auto json =
        vm::trace_native_candidate_region(uint64_t(arg_ea(argv[0])), uint64_t(argv[1].num));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_candidate_input(idc_value_t *argv, idc_value_t *r)
{
    const auto request = arg_string(argv[2]);
    const auto json =
        vm::trace_native_candidate_region_input(uint64_t(arg_ea(argv[0])), uint64_t(argv[1].num),
                                                std::string(request.c_str(), request.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_candidate_shadow(idc_value_t *argv, idc_value_t *r)
{
    const auto path = arg_string(argv[2]);
    const auto json = vm::trace_native_candidate_shadow(
        uint64_t(arg_ea(argv[0])), uint64_t(argv[1].num), std::string(path.c_str(), path.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_candidate_shadow_use(idc_value_t *argv, idc_value_t *r)
{
    const auto path = arg_string(argv[2]);
    const auto request = arg_string(argv[3]);
    const auto json = vm::trace_native_candidate_shadow_use(
        uint64_t(arg_ea(argv[0])), uint64_t(argv[1].num), std::string(path.c_str(), path.length()),
        std::string(request.c_str(), request.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_candidate_shadow_states(idc_value_t *argv, idc_value_t *r)
{
    const auto path = arg_string(argv[2]);
    const auto json = vm::trace_native_candidate_shadow_states(
        uint64_t(arg_ea(argv[0])), uint64_t(argv[1].num), std::string(path.c_str(), path.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_candidate_shadow_replay(idc_value_t *argv, idc_value_t *r)
{
    const auto request = arg_string(argv[2]);
    const auto json =
        vm::trace_native_candidate_shadow_replay(uint64_t(arg_ea(argv[0])), uint64_t(argv[1].num),
                                                 std::string(request.c_str(), request.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_candidate_shadow_checkpoint(idc_value_t *argv, idc_value_t *r)
{
    const auto request = arg_string(argv[2]);
    const auto json = vm::trace_native_candidate_shadow_checkpoint(
        uint64_t(arg_ea(argv[0])), uint64_t(argv[1].num),
        std::string(request.c_str(), request.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_candidate_shadow_replay_memory(idc_value_t *argv, idc_value_t *r)
{
    const auto request = arg_string(argv[2]);
    const auto json = vm::trace_native_candidate_shadow_replay_memory(
        uint64_t(arg_ea(argv[0])), uint64_t(argv[1].num),
        std::string(request.c_str(), request.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_owned_shadow_replay_memory(idc_value_t *argv, idc_value_t *r)
{
    const auto request = arg_string(argv[2]);
    const auto json = vm::trace_native_owned_shadow_replay_memory(
        uint64_t(arg_ea(argv[0])), uint64_t(argv[1].num),
        std::string(request.c_str(), request.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_input(idc_value_t *argv, idc_value_t *r)
{
    const auto request = arg_string(argv[2]);
    const auto json =
        vm::trace_native_region_input(uint64_t(resolve_function(argv[0])), uint64_t(argv[1].num),
                                      std::string(request.c_str(), request.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_walk(idc_value_t *argv, idc_value_t *r)
{
    const auto request = arg_string(argv[2]);
    const auto json =
        vm::trace_native_region_walk(uint64_t(resolve_function(argv[0])), uint64_t(argv[1].num),
                                     std::string(request.c_str(), request.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_check(idc_value_t *argv, idc_value_t *r)
{
    const auto request = arg_string(argv[2]);
    const auto json =
        vm::trace_native_region_check(uint64_t(resolve_function(argv[0])), uint64_t(argv[1].num),
                                      std::string(request.c_str(), request.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_temporal(idc_value_t *argv, idc_value_t *r)
{
    const auto request = arg_string(argv[2]), bindings = arg_string(argv[3]);
    const auto json =
        vm::trace_native_region_temporal(uint64_t(resolve_function(argv[0])), uint64_t(argv[1].num),
                                         std::string(request.c_str(), request.length()),
                                         std::string(bindings.c_str(), bindings.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_trace_temporal_check(idc_value_t *argv, idc_value_t *r)
{
    const auto request = arg_string(argv[2]), bindings = arg_string(argv[3]);
    const auto json = vm::trace_native_region_temporal_check(
        uint64_t(resolve_function(argv[0])), uint64_t(argv[1].num),
        std::string(request.c_str(), request.length()),
        std::string(bindings.c_str(), bindings.length()));
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_temporal_strings(idc_value_t *argv, idc_value_t *r)
{
    const auto input = arg_string(argv[1]), models = arg_string(argv[2]);
    r->set_string(vm::inspect_native_temporal_strings(uint64_t(resolve_function(argv[0])),
                                                      std::string(input.c_str(), input.length()),
                                                      std::string(models.c_str(), models.length()))
                      .c_str());
    return eOk;
}
error_t idaapi idc_vm_temporal_string_state(idc_value_t *argv, idc_value_t *r)
{
    const auto identity = arg_string(argv[1]);
    r->set_string(vm::native_temporal_string_state(uint64_t(argv[0].num),
                                                   std::string(identity.c_str(), identity.length()))
                      .c_str());
    return eOk;
}
error_t idaapi idc_vm_temporal_prefix_strings(idc_value_t *argv, idc_value_t *r)
{
    const auto input = arg_string(argv[1]), models = arg_string(argv[2]);
    r->set_string(
        vm::inspect_native_temporal_prefix_strings(uint64_t(resolve_function(argv[0])),
                                                   std::string(input.c_str(), input.length()),
                                                   std::string(models.c_str(), models.length()))
            .c_str());
    return eOk;
}

error_t idc_vm_observations(idc_value_t *argv, idc_value_t *r, bool validate)
{
    const auto function = uint64_t(resolve_function(argv[0]));
    hybrid::Session *session = current_session();
    const auto source = session ? session->evidence() : nullptr;
    if (!source || source->scope.function_start != function)
    {
        r->set_string(
            "{\"schema\":1,\"available\":false,\"states_available\":false,\"states\":[],\"states_reason\":\"no capture for selected function\"}");
        return eOk;
    }
    const auto revision = hybrid::hybrid_evidence_snapshot_revision(source);
    const auto json = vm::inspect_regions(
        function, false, source.get(), revision,
        revision != 0 && hybrid::hybrid_evidence_snapshot_is_fresh(source), validate);
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_vm_states(idc_value_t *argv, idc_value_t *r)
{
    return idc_vm_observations(argv, r, false);
}

error_t idaapi idc_vm_transitions(idc_value_t *argv, idc_value_t *r)
{
    return idc_vm_observations(argv, r, true);
}

error_t idaapi idc_solver_state(idc_value_t *argv, idc_value_t *r)
{
    const auto json = hybrid::solver_inspection_json(uint64_t(resolve_function(argv[0])), true);
    r->set_string(json.c_str());
    return eOk;
}

error_t idaapi idc_native_evidence(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function = resolve_function(argv[0]);
    Host *host = current_host();
    const auto *engine = host ? host->native_analysis_engine() : nullptr;
    const auto view = engine && function != BADADDR ? engine->inspect(uint64_t(function))
                                                    : ida_analysis::NativeInspection{};
    std::ostringstream out;
    out << "{\"schema\":1,\"available\":" << (view.available ? "true" : "false")
        << ",\"database\":" << inspection_json_quote(std::to_string(view.database))
        << ",\"function\":" << inspection_json_quote(hybrid::view_hex(view.function))
        << ",\"omitted\":" << view.omitted;
    inspection_json_rows(out, "records", view.records);
    out << '}';
    r->set_string(out.str().c_str());
    return eOk;
}

error_t idaapi idc_native_condition_diagnostics(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function = resolve_function(argv[0]);
    Host *host = current_host();
    const auto *engine = host ? host->native_analysis_engine() : nullptr;
    const auto view = engine && function != BADADDR ? engine->inspect_conditions(uint64_t(function))
                                                    : ida_analysis::NativeConditionInspection{};
    std::ostringstream out;
    out << "{\"schema\":1,\"available\":" << (view.available ? "true" : "false")
        << ",\"database\":" << inspection_json_quote(std::to_string(view.database))
        << ",\"function\":" << inspection_json_quote(hybrid::view_hex(view.function))
        << ",\"heads_examined\":" << view.heads_examined
        << ",\"condition_sites\":" << view.condition_sites << ",\"omitted\":" << view.omitted
        << ",\"truncated\":" << (view.truncated ? "true" : "false")
        << ",\"limits\":{\"heads\":4096,\"sites\":64,\"support\":64}"
        << ",\"scope\":"
        << inspection_json_quote(
               "Read-only bounded owned-function condition diagnostics; model decisions are not lowering proofs or IDA publications");
    inspection_json_rows(out, "records", view.records);
    out << '}';
    r->set_string(out.str().c_str());
    return eOk;
}

error_t native_region_facts(idc_value_t *argv, idc_value_t *r, bool candidate_decode)
{
    const ea_t root = arg_ea(argv[0]);
    Host *host = current_host();
    const auto *engine = host ? host->native_analysis_engine() : nullptr;
    auto view = engine && root != BADADDR ? engine->inspect_region(uint64_t(root), candidate_decode)
                                          : ida_analysis::X86RegionInspection{};
    view.candidate_decode = candidate_decode;
    if (!engine || root == BADADDR)
    {
        view.root = uint64_t(root);
        view.reason = "native analysis context or exact root unavailable";
    }
    std::ostringstream out;
    out << "{\"schema\":1,\"available\":" << (view.available ? "true" : "false")
        << ",\"converged\":" << (view.converged ? "true" : "false")
        << ",\"truncated\":" << (view.truncated ? "true" : "false")
        << ",\"database\":" << inspection_json_quote(std::to_string(view.database))
        << ",\"root\":" << inspection_json_quote(hybrid::view_hex(view.root))
        << ",\"address_bits\":" << view.address_bits
        << ",\"incoming_examined\":" << view.incoming_examined
        << ",\"context\":" << inspection_json_quote(hybrid::view_hex(view.context))
        << ",\"flag_encoding\":"
        << inspection_json_quote(
               "Abstract bits: CF=1, PF=2, AF=4, ZF=8, SF=16, OF=32; not EFLAGS/RFLAGS positions")
        << ",\"reason\":" << inspection_json_quote(view.reason)
        << ",\"limits\":{\"nodes\":128,\"rounds\":128,\"incoming_per_node\":256}"
        << ",\"scope\":"
        << inspection_json_quote(
               candidate_decode
                   ? "Conditional byte-decode candidate at an explicit executable data head; no IDA code classification, reachability, publication or VM identity; known external entries start unknown; flat unchanged-code normal-completion model, calls require normal return"
                   : "Static must-facts conditional on entry at the selected ownerless root, before a region exit; known external entries start unknown; flat unchanged-code normal-completion model, calls require normal return; no whole-program reachability, IDA publication or VM identity")
        << ",\"published\":false";
    if (candidate_decode)
        out << ",\"candidate_decode\":true";
    inspection_json_rows(out, "nodes", view.nodes);
    inspection_json_rows(out, "edges", view.edges);
    inspection_json_rows(out, "records", view.records);
    out << '}';
    r->set_string(out.str().c_str());
    return eOk;
}

error_t idaapi idc_native_stream_preview(idc_value_t *argv, idc_value_t *r)
{
    const auto root = arg_ea(argv[0]);
    auto *host = current_host();
    const auto *engine = host ? host->native_analysis_engine() : nullptr;
    using View = ida_analysis::StreamInspection;
    auto view = engine ? engine->inspect_stream(root) : View{};
    if (!engine)
        view.reason = "native analysis context unavailable";
    std::ostringstream out;
    out << "{\"schema\":1,\"available\":" << (view.available ? "true" : "false")
        << ",\"root\":" << inspection_json_quote(hybrid::view_hex(root))
        << ",\"published\":false,\"truncated\":" << (view.truncated ? "true" : "false")
        << ",\"reason\":" << inspection_json_quote(view.reason)
        << ",\"scope\":\"Owned AMD64 entry; flat ordinary single-threaded memory, unchanged code, normal completion. Conditional facts are not repairs.\""
        << ",\"limits\":{\"bytes\":" << View::byte_limit << ",\"nodes\":" << View::node_limit
        << ",\"edges\":" << View::edge_limit << "}";
    inspection_json_rows(out, "nodes", view.nodes);
    inspection_json_rows(out, "edges", view.edges);
    inspection_json_rows(out, "conflicts", view.conflicts);
    inspection_json_rows(out, "records", view.records);
    inspection_json_rows(out, "repairs", view.repairs);
    out << '}';
    r->set_string(out.str().c_str());
    return eOk;
}

error_t idaapi idc_native_region_facts(idc_value_t *argv, idc_value_t *r)
{
    return native_region_facts(argv, r, false);
}

error_t idaapi idc_native_candidate_region(idc_value_t *argv, idc_value_t *r)
{
    return native_region_facts(argv, r, true);
}

error_t idaapi idc_evidence_state(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    hybrid::Session *session = current_session();
    const auto source = session ? session->evidence() : nullptr;
    const bool available =
        source && function_ea != BADADDR && source->scope.function_start == uint64_t(function_ea);
    const auto revision = available ? hybrid::hybrid_evidence_snapshot_revision(source) : 0;
    std::ostringstream out;
    out << "{\"database\":\"" << int64_t(get_dbctx_id())
        << "\",\"available\":" << (available ? "true" : "false") << ",\"fresh\":"
        << (available && revision != 0 && hybrid::hybrid_evidence_snapshot_is_fresh(source)
                ? "true"
                : "false")
        << ",\"revision\":\"" << hybrid::view_hex(revision) << "\""
        << ",\"generation\":\"" << hybrid::view_hex(available ? source->scope.generation : 0)
        << "\"}";
    r->set_string(out.str().c_str());
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_rax_cancel() -> long
//--------------------------------------------------------------------------
error_t idaapi idc_rax_cancel(idc_value_t *, idc_value_t *r)
{
    hybrid::Session *session = current_session();
    if (session == nullptr)
    {
        r->set_long(0);
        return eOk;
    }
    session->cancel();
    r->set_long(1);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_rax_clear() -> long
//--------------------------------------------------------------------------
error_t idaapi idc_rax_clear(idc_value_t *, idc_value_t *r)
{
    hybrid::Session *session = current_session();
    if (session == nullptr)
    {
        r->set_long(0);
        return eOk;
    }
    session->clear();
    r->set_long(1);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_rax_summary(ea) -> object
//--------------------------------------------------------------------------
#define CHERNOBOG_IDC_EVIDENCE_FIELDS(X)                                                           \
    X(ida_instruction_heads)                                                                       \
    X(static_instructions)                                                                         \
    X(ida_macro_heads)                                                                             \
    X(ida_macro_components)                                                                        \
    X(smir_effects)                                                                                \
    X(completed_runs)                                                                              \
    X(returned_runs)                                                                               \
    X(definitive_terminal_runs)                                                                    \
    X(instruction_budget_runs)                                                                     \
    X(timeout_runs)                                                                                \
    X(escaped_image_runs)                                                                          \
    X(function_boundary_runs)                                                                      \
    X(unmodeled_external_runs)                                                                     \
    X(environment_model_failure_runs)                                                              \
    X(external_model_runs)                                                                         \
    X(synthetic_entry_context_runs)                                                                \
    X(attempted_steps_unknown_runs)                                                                \
    X(summarized_calls)                                                                            \
    X(executed_instruction_addresses)                                                              \
    X(executed_addresses_without_static_record)                                                    \
    X(conditional_observations)                                                                    \
    X(conditional_sites)                                                                           \
    X(predicate_state_inputs)                                                                      \
    X(indirect_targets)                                                                            \
    X(indirect_sites)                                                                              \
    X(unique_indirect_targets)                                                                     \
    X(image_reads)                                                                                 \
    X(image_writes)                                                                                \
    X(final_write_ranges)                                                                          \
    X(pointer_value_reads)                                                                         \
    X(executable_pointer_reads)                                                                    \
    X(self_modifying_ranges)                                                                       \
    X(decoder_disagreements)                                                                       \
    X(decoder_disagreement_flags)                                                                  \
    X(decoder_comparisons)                                                                         \
    X(decoder_size_disagreements)                                                                  \
    X(decoder_flow_disagreements)                                                                  \
    X(decoder_target_disagreements)                                                                \
    X(decoder_fallthrough_disagreements)                                                           \
    X(context_identity_ranges)                                                                     \
    X(permission_violating_runs)                                                                   \
    X(memory_observation_requested_runs)                                                           \
    X(memory_observation_available_runs)                                                           \
    X(context_incomplete_runs)                                                                     \
    X(allocation_lifetimes)                                                                        \
    X(use_snapshots)                                                                               \
    X(temporal_observation_available_runs)                                                         \
    X(temporal_capture_complete_runs)                                                              \
    X(temporal_capture_truncated_runs)                                                             \
    X(temporal_prefix_complete_runs)                                                               \
    X(entry_sites_visited)

error_t idaapi idc_rax_summary(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    hybrid::Session *session = current_session();
    std::shared_ptr<const hybrid::TargetEvidence> evidence =
        session != nullptr ? session->evidence() : nullptr;
    // Evidence belongs to exactly one function at a time; a request for any
    // other function reports "unavailable" rather than the wrong function's
    // observations.
    const bool matches = evidence != nullptr && function_ea != BADADDR &&
                         evidence->scope.function_start == uint64_t(function_ea);

    const hybrid::TargetEvidence fallback;
    const hybrid::TargetEvidence &data = matches ? *evidence : fallback;

    make_object(r);
    set_u64(r, "ea", uint64_t(function_ea));
    set_bool(r, "available", matches);
    set_bool(r, "fresh",
             matches && hybrid::hybrid_current_evidence_is_fresh(uint64_t(function_ea)));
    set_u64(r, "generation", data.scope.generation);
    set_u64(r, "function_hash", data.scope.function_hash);
    set_u64(r, "image_hash", data.scope.image_hash);
    set_u64(r, "focus", data.scope.focus_address);
    set_str(r, "arch", arch_name(data.architecture));
    set_str(r, "name", data.function_profile.name.c_str());
    set_str(r, "objc_selector", data.function_profile.objc_selector.c_str());
    set_size(r, "explicit_arguments", data.function_profile.explicit_arguments);
    set_bool(r, "explicit_arguments_known", data.function_profile.explicit_arguments_known);
    set_bool(r, "entry_inputs_truncated", data.summary.entry_inputs_truncated);
    set_size(r, "inputs", data.inputs.size());
    set_size(r, "runs", data.runs.size());
    set_size(r, "branches", data.branches.size());
    set_size(r, "indirect_observations", data.indirect_targets.size());
    set_str(r, "diagnostic", data.diagnostic.c_str());
    set_u64(r, "context_identity_bytes", data.summary.context_identity_bytes);
#define X(field) set_size(r, #field, data.summary.field);
    CHERNOBOG_IDC_EVIDENCE_FIELDS(X)
#undef X
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_rax_string_count(ea) -> long
// chernobog_rax_string(ea, index) -> object
//
// Consensus NUL-terminated runtime witnesses: identical bytes at the same
// image address in every run for which final memory was observable. They are
// cross-run witnesses, never universal claims.
//--------------------------------------------------------------------------
std::vector<hybrid::RuntimeStringCandidate> runtime_strings(ea_t function_ea)
{
    if (function_ea == BADADDR)
        return {};
    return hybrid::hybrid_current_runtime_strings(uint64_t(function_ea));
}

error_t idaapi idc_rax_string_count(idc_value_t *argv, idc_value_t *r)
{
    r->set_long(sval_t(runtime_strings(resolve_function(argv[0])).size()));
    return eOk;
}

error_t idaapi idc_rax_string(idc_value_t *argv, idc_value_t *r)
{
    const std::vector<hybrid::RuntimeStringCandidate> candidates =
        runtime_strings(resolve_function(argv[0]));
    const sval_t index = argv[1].num;
    const bool valid = index >= 0 && size_t(index) < candidates.size();

    const hybrid::RuntimeStringCandidate fallback;
    const hybrid::RuntimeStringCandidate &candidate = valid ? candidates[size_t(index)] : fallback;

    make_object(r);
    set_bool(r, "ok", valid);
    set_u64(r, "address", candidate.address);
    set_str(r, "value", candidate.value.c_str());
    set_size(r, "length", candidate.value.size());
    set_size(r, "observations", candidate.observations);
    set_size(r, "eligible_runs", candidate.eligible_runs);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_rax_use_string_count(ea) / chernobog_rax_use_string(ea, index)
// Exact-current use witnesses. Heap addresses are run-specific evidence only.
//--------------------------------------------------------------------------
error_t idaapi idc_rax_use_string_count(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    r->set_long(
        function_ea == BADADDR
            ? 0
            : sval_t(hybrid::hybrid_current_inspection_use_strings(uint64_t(function_ea)).size()));
    return eOk;
}

error_t idaapi idc_rax_use_string(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    const auto candidates =
        function_ea == BADADDR
            ? std::vector<hybrid::RuntimeUseStringCandidate>{}
            : hybrid::hybrid_current_inspection_use_strings(uint64_t(function_ea));
    const sval_t index = argv[1].num;
    const bool valid = index >= 0 && size_t(index) < candidates.size();
    const hybrid::RuntimeUseStringCandidate fallback;
    const auto &candidate = valid ? candidates[size_t(index)] : fallback;
    const auto &use = candidate.use;
    make_object(r);
    set_bool(r, "ok", valid);
    set_str(r, "value", candidate.value.c_str());
    set_u64(r, "context", use.context);
    set_u64(r, "site", use.site);
    set_u64(r, "callee", use.callee);
    set_u64(r, "occurrence", use.occurrence);
    set_u64(r, "argument", uint64_t(int64_t(use.argument)));
    set_str(r, "producer", hybrid::use_producer_name(use.producer));
    set_u64(r, "first_sequence",
            candidate.read_fragments.empty() ? use.sequence
                                             : candidate.read_fragments.front().front().sequence);
    set_u64(r, "last_sequence",
            candidate.read_fragments.empty() ? use.sequence
                                             : candidate.read_fragments.front().back().sequence);
    set_size(r, "read_count",
             candidate.read_fragments.empty() ? 1 : candidate.read_fragments.front().size());
    set_u64(r, "observed_bytes", use.observed_size);
    set_u64(r, "model_kind", use.model_kind);
    set_u64(r, "object_site", use.object_site);
    set_u64(r, "object_callee", use.object_callee);
    set_u64(r, "object_occurrence", use.object_occurrence);
    set_u64(r, "object_size", use.object_size);
    set_u64(r, "offset", uint64_t(use.offset));
    set_size(r, "prefix_runs", candidate.prefix_runs);
    set_str(r, "truth", "observation");
    set_size(r, "observations", candidate.witnesses.size());
    set_size(r, "eligible_runs", candidate.eligible_runs);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_rax_target_count(ea, insn_ea) -> long
// chernobog_rax_target(ea, insn_ea, index) -> object
//
// Observation-only candidates for an unresolved call/jump. Repeated concrete
// runs cannot establish that no other target exists, so there is deliberately
// no "unique target" entry point.
//--------------------------------------------------------------------------
std::vector<hybrid::HybridObservedTargetCandidate> indirect_targets(ea_t function_ea,
                                                                    ea_t instruction)
{
    if (function_ea == BADADDR || instruction == BADADDR)
        return {};
    return hybrid::hybrid_current_indirect_target_candidates(uint64_t(function_ea),
                                                             uint64_t(instruction));
}

error_t idaapi idc_rax_target_count(idc_value_t *argv, idc_value_t *r)
{
    r->set_long(sval_t(indirect_targets(resolve_function(argv[0]), arg_ea(argv[1])).size()));
    return eOk;
}

error_t idaapi idc_rax_target(idc_value_t *argv, idc_value_t *r)
{
    const std::vector<hybrid::HybridObservedTargetCandidate> candidates =
        indirect_targets(resolve_function(argv[0]), arg_ea(argv[1]));
    const sval_t index = argv[2].num;
    const bool valid = index >= 0 && size_t(index) < candidates.size();

    const hybrid::HybridObservedTargetCandidate fallback;
    const hybrid::HybridObservedTargetCandidate &candidate =
        valid ? candidates[size_t(index)] : fallback;

    make_object(r);
    set_bool(r, "ok", valid);
    set_u64(r, "target", candidate.target);
    set_str(r, "kind", edge_kind_name(candidate.kind));
    set_size(r, "observations", candidate.observations);
    set_size(r, "runs", candidate.runs.size());
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_rax_branch(ea, insn_ea, expected_taken) -> object
//
// Cross-check a universal branch claim against concrete observations. `veto`
// is true only when a context-complete run contradicts the claim.
//--------------------------------------------------------------------------
error_t idaapi idc_rax_branch(idc_value_t *argv, idc_value_t *r)
{
    const ea_t function_ea = resolve_function(argv[0]);
    const ea_t instruction = arg_ea(argv[1]);
    const bool addressable = function_ea != BADADDR && instruction != BADADDR;

    const hybrid::HybridBranchCheck check =
        addressable ? hybrid::hybrid_check_current_branch_claim(
                          uint64_t(function_ea), uint64_t(instruction), argv[2].num != 0)
                    : hybrid::HybridBranchCheck();

    make_object(r);
    set_bool(r, "available", check.evidence_available);
    set_bool(r, "current", check.snapshot_current);
    set_u64(r, "generation", check.generation);
    set_bool(r, "veto", check.veto());
    set_num(r, "verdict", sval_t(check.claim.verdict));
    set_str(r, "verdict_name", hybrid::hybrid_branch_verdict_name(check.claim.verdict));
    set_size(r, "matching", check.claim.matching);
    set_size(r, "opposing", check.claim.opposing);
    set_size(r, "opposing_context_complete", check.claim.opposing_context_complete);
    set_size(r, "other", check.claim.other);
    return eOk;
}

//--------------------------------------------------------------------------
// MBA rule registry
//--------------------------------------------------------------------------
error_t idaapi idc_rule_stats(idc_value_t *, idc_value_t *r)
{
    make_object(r);
    const rules::RuleRegistry &registry = rules::RuleRegistry::instance();
    set_bool(r, "initialized", registry.is_initialized());
    set_size(r, "rules", registry.rule_count());
    set_size(r, "patterns", registry.pattern_count());
    set_size(r, "verified", registry.verified_rule_count());
    set_size(r, "rejected", registry.rejected_rule_count());
    set_size(r, "total_matches", registry.total_matches());
    set_size(r, "successful_matches", registry.successful_matches());
    const auto instances = rules::instance_verification_stats();
    set_size(r, "instance_verified", instances.verified);
    set_size(r, "instance_disproved", instances.disproved);
    set_size(r, "instance_unsupported", instances.unsupported);
    set_size(r, "instance_unknown", instances.unknown);
    set_size(r, "instance_unrecorded_rejections", instances.unrecorded_rejections);
    std::ostringstream reasons;
    reasons << '[';
    for (size_t i = 0; i < instances.rejection_reasons.size(); ++i)
    {
        const auto &entry = instances.rejection_reasons[i];
        if (i != 0)
            reasons << ',';
        reasons << "{\"status\":"
                << inspection_json_quote(rules::rule_verification_status_name(entry.status))
                << ",\"width_bits\":" << entry.bit_width
                << ",\"reason\":" << inspection_json_quote(entry.detail)
                << ",\"count\":" << entry.count << '}';
    }
    reasons << ']';
    set_str(r, "instance_rejection_reasons", reasons.str().c_str());
    const auto diagnostics = mba_diagnostics::snapshot();
    std::ostringstream matching;
    matching << "{\"schema\":1,\"events\":" << diagnostics.events
             << ",\"unrecorded\":" << diagnostics.unrecorded << ",\"counts\":{";
    for (size_t i = 0; i < mba_diagnostics::outcome_count; ++i)
    {
        if (i != 0)
            matching << ',';
        matching << inspection_json_quote(
                        mba_diagnostics::outcome_name(mba_diagnostics::Outcome(i)))
                 << ':' << diagnostics.counts[i];
    }
    matching << "},\"samples\":[";
    for (size_t i = 0; i < diagnostics.samples.size(); ++i)
    {
        const auto &sample = diagnostics.samples[i];
        if (i != 0)
            matching << ',';
        matching << "{\"outcome\":"
                 << inspection_json_quote(mba_diagnostics::outcome_name(sample.outcome))
                 << ",\"entry\":" << sample.site.entry << ",\"source\":" << sample.site.source
                 << ",\"maturity\":" << sample.site.maturity << ",\"block\":" << sample.site.block
                 << ",\"opcode\":" << sample.site.opcode
                 << ",\"width_bytes\":" << sample.site.width_bytes
                 << ",\"indexed_patterns\":" << sample.indexed_patterns
                 << ",\"structural_matches\":" << sample.structural_matches
                 << ",\"candidate_rejections\":" << sample.candidate_rejections
                 << ",\"constant_rejections\":" << sample.constant_rejections
                 << ",\"reason\":" << inspection_json_quote(sample.detail)
                 << ",\"rule\":" << inspection_json_quote(sample.rule)
                 << ",\"count\":" << sample.count << '}';
    }
    matching << "]}";
    set_str(r, "matching_diagnostics", matching.str().c_str());
    return eOk;
}

error_t idaapi idc_rule_count(idc_value_t *, idc_value_t *r)
{
    r->set_long(sval_t(rules::RuleRegistry::instance().rule_count()));
    return eOk;
}

error_t idaapi idc_rule_patterns(idc_value_t *, idc_value_t *r)
{
    r->set_string(rules::RuleRegistry::instance().catalog_pattern_snapshot().c_str());
    return eOk;
}

error_t idaapi idc_rule_inputs(idc_value_t *, idc_value_t *r)
{
    const auto value = mba_diagnostics::snapshot(true);
    std::ostringstream out;
    out << "{\"schema\":2,\"sample_limit\":" << value.input_limit
        << ",\"events\":" << value.input_events << ",\"unrecorded\":" << value.input_unrecorded
        << ",\"counts\":{";
    for (size_t index = 0; index < mba_diagnostics::capture_status_count; ++index)
    {
        if (index)
            out << ',';
        out << inspection_json_quote(
                   mba_diagnostics::capture_status_name(mba_diagnostics::CaptureStatus(index)))
            << ':' << value.input_counts[index];
    }
    out << "},\"samples\":[";
    for (size_t index = 0; index < value.inputs.size(); ++index)
    {
        if (index)
            out << ',';
        const auto &sample = value.inputs[index];
        const auto &event = sample.event;
        out << "{\"outcome\":"
            << inspection_json_quote(mba_diagnostics::outcome_name(event.outcome))
            << ",\"entry\":" << event.site.entry << ",\"source\":" << event.site.source
            << ",\"maturity\":" << event.site.maturity << ",\"block\":" << event.site.block
            << ",\"opcode\":" << event.site.opcode << ",\"width_bytes\":" << event.site.width_bytes
            << ",\"indexed_patterns\":" << event.indexed_patterns
            << ",\"structural_matches\":" << event.structural_matches
            << ",\"candidate_rejections\":" << event.candidate_rejections
            << ",\"constant_rejections\":" << event.constant_rejections
            << ",\"reason\":" << inspection_json_quote(event.detail)
            << ",\"rule\":" << inspection_json_quote(event.rule) << ",\"count\":" << event.count
            << ",\"capture_status\":"
            << inspection_json_quote(mba_diagnostics::capture_status_name(sample.input.status))
            << ",\"input\":" << (sample.input.payload.empty() ? "null" : sample.input.payload)
            << '}';
    }
    out << "]}";
    r->set_string(out.str().c_str());
    return eOk;
}

error_t idaapi idc_rule_name(idc_value_t *argv, idc_value_t *r)
{
    const std::vector<std::string> names = rules::RuleRegistry::instance().list_rules();
    const sval_t index = argv[0].num;
    r->set_string(index >= 0 && size_t(index) < names.size() ? names[size_t(index)].c_str() : "");
    return eOk;
}

error_t idaapi idc_rule_hits(idc_value_t *argv, idc_value_t *r)
{
    const std::map<std::string, size_t> statistics =
        rules::RuleRegistry::instance().get_hit_statistics();
    const auto found = statistics.find(arg_string(argv[0]).c_str());
    r->set_long(found == statistics.end() ? -1 : sval_t(found->second));
    return eOk;
}

error_t idaapi idc_rule_reset_stats(idc_value_t *, idc_value_t *r)
{
    rules::RuleRegistry::instance().clear_statistics();
    rules::reset_instance_verification_stats();
    mba_diagnostics::reset();
    r->set_long(1);
    return eOk;
}

//--------------------------------------------------------------------------
// chernobog_help() -> string
//--------------------------------------------------------------------------
error_t idaapi idc_warbird_start(idc_value_t *args, idc_value_t *result)
{
    result->set_string(chernobog::warbird::start(uint64_t(arg_ea(args[0])), unsigned(args[1].num),
                                                 arg_string(args[2]).c_str())
                           .c_str());
    return eOk;
}
error_t idaapi idc_warbird_poll(idc_value_t *, idc_value_t *result)
{
    result->set_string(chernobog::warbird::poll().c_str());
    return eOk;
}
error_t idaapi idc_warbird_cancel(idc_value_t *, idc_value_t *result)
{
    result->set_string(chernobog::warbird::cancel().c_str());
    return eOk;
}
error_t idaapi idc_warbird_profiles(idc_value_t *, idc_value_t *result)
{
    result->set_string(chernobog::warbird::profile_json().c_str());
    return eOk;
}

error_t idaapi idc_help(idc_value_t *, idc_value_t *r);

error_t idaapi idc_recover_indirect_regions(idc_value_t *argv, idc_value_t *r)
{
    if (!ready_host())
        r->set_string("{\"error\":\"decompiler unavailable\"}");
    else
        r->set_string(indirect_branch_handler_t::recover_regions(resolve_function(argv[0]),
                                                                 unsigned(argv[1].num))
                          .c_str());
    return eOk;
}

//--------------------------------------------------------------------------
// Function table
//--------------------------------------------------------------------------
const char args_none[] = {0};
const char args_ea[] = {VT_LONG, 0};
const char args_long[] = {VT_LONG, 0};
const char args_str[] = {VT_STR, 0};
const char args_ea_str[] = {VT_LONG, VT_STR, 0};
// Variadic so the option value reaches the handler unconverted.
const char args_str_value[] = {VT_STR, VT_WILD, 0};
const char args_ea_ea[] = {VT_LONG, VT_LONG, 0};
const char args_ea_long[] = {VT_LONG, VT_LONG, 0};
const char args_ea_long_str[] = {VT_LONG, VT_LONG, VT_STR, 0};
const char args_ea_long_str_str[] = {VT_LONG, VT_LONG, VT_STR, VT_STR, 0};
const char args_ea_str_str[] = {VT_LONG, VT_STR, VT_STR, 0};
const char args_ea_ea_long[] = {VT_LONG, VT_LONG, VT_LONG, 0};

const idc_entry_t idc_entries[] = {
    // Introspection and lifecycle
    {"chernobog_help", idc_help, args_none, "chernobog_help()", "This table as text"},
    {"chernobog_version", idc_version, args_none, "chernobog_version()",
     "Build revision, source fingerprint, SDK, and pinned rax revision"},
    {"chernobog_status", idc_status, args_none, "chernobog_status()",
     "Lifecycle, mode, rax, rule, and architecture state"},
    {"chernobog_activate", idc_activate, args_none, "chernobog_activate()",
     "Install the Hex-Rays lifecycle now; 1 when ready"},

    // Options
    {"chernobog_get_option", idc_get_option, args_str, "chernobog_get_option(name)",
     "Current value of an option alias or CHERNOBOG_ variable"},
    {"chernobog_set_option", idc_set_option, args_str_value, "chernobog_set_option(name, value)",
     "Set an option for this process; 1 on success"},
    {"chernobog_settings", idc_settings, args_none, "chernobog_settings()",
     "Open the runtime settings dialog; options apply to this IDA process"},
    {"chernobog_list_options", idc_list_options, args_none, "chernobog_list_options()",
     "Aliases, variables, current values, and descriptions"},

    // Analysis
    {"chernobog_detect", idc_detect, args_ea, "chernobog_detect(ea)",
     "Obfuscation candidates from uncached LOCOPT microcode"},
    {"chernobog_obf_names", idc_obf_names, args_long, "chernobog_obf_names(mask)",
     "Comma-separated names for an obfuscation mask"},
    {"chernobog_analyze", idc_analyze, args_ea, "chernobog_analyze(ea)",
     "Print the Ctrl+Shift+A candidate report"},
    {"chernobog_detect_flatten", idc_detect_flatten, args_ea, "chernobog_detect_flatten(ea)",
     "Control-flow flattening detector evidence"},

    // Transformation
    {"chernobog_deobfuscate", idc_deobfuscate, args_ea, "chernobog_deobfuscate(ea)",
     "Run the Ctrl+Shift+D action on one function"},
    {"chernobog_deobfuscate_text", idc_deobfuscate_text, args_ea, "chernobog_deobfuscate_text(ea)",
     "Admit, re-decompile uncached, and return the pseudocode"},
    {"chernobog_deep_deobfuscate", idc_deep_deobfuscate, args_ea, "chernobog_deep_deobfuscate(ea)",
     "Fresh deobfuscation with a scoped 30 s semantic MBA budget; 1 on success"},
    {"chernobog_deep_deobfuscate_text", idc_deep_deobfuscate_text, args_ea,
     "chernobog_deep_deobfuscate_text(ea)", "Fresh deep deobfuscation returning pseudocode"},
    {"chernobog_mba_smt_stats", idc_mba_smt_stats, args_ea, "chernobog_mba_smt_stats(ea)",
     "JSON statistics for the latest function semantic-analysis generation"},
    {"chernobog_decompile", idc_decompile, args_ea, "chernobog_decompile(ea)",
     "Pseudocode for a function without forcing a new pass"},
    {"chernobog_deobfuscate_range", idc_deobfuscate_range, args_ea_ea,
     "chernobog_deobfuscate_range(start, end)", "Deobfuscate every function entry in [start, end)"},
    {"chernobog_deobfuscate_all", idc_deobfuscate_all, args_none, "chernobog_deobfuscate_all()",
     "Deobfuscate every function in the database"},

    {"chernobog_warbird_start", idc_warbird_start, args_ea_long_str,
     "chernobog_warbird_start(ea, profile_index, hexadecimal_key)",
     "Start bounded in-process WARBIRD diagnostics on an immutable snapshot"},
    {"chernobog_warbird_poll", idc_warbird_poll, args_none, "chernobog_warbird_poll()",
     "Poll diagnostics; stale results are discarded, no pseudocode substitution"},
    {"chernobog_warbird_cancel", idc_warbird_cancel, args_none, "chernobog_warbird_cancel()",
     "Cancel the active WARBIRD diagnostic job"},
    {"chernobog_warbird_profiles", idc_warbird_profiles, args_none, "chernobog_warbird_profiles()",
     "List the three native profiles and all eleven documented entry keys"},

    // Admission and tracking
    {"chernobog_request", idc_request, args_ea, "chernobog_request(ea)",
     "Admit a function for the next decompilation"},
    {"chernobog_enabled_for", idc_enabled_for, args_ea, "chernobog_enabled_for(ea)",
     "1 when auto mode or an explicit request admits this function"},
    {"chernobog_pending", idc_pending, args_ea, "chernobog_pending(ea)",
     "1 when the LOCOPT pipeline has not completed for this function"},
    {"chernobog_clear_function", idc_clear_function, args_ea, "chernobog_clear_function(ea)",
     "Drop per-function tracking and rax evidence"},
    {"chernobog_clear_all", idc_clear_all, args_none, "chernobog_clear_all()",
     "Drop every cache and tracking set for this database"},
    {"chernobog_clear_cache", idc_clear_cache, args_none, "chernobog_clear_cache()",
     "Clear the Hex-Rays decompiler cache"},

    // Native, pre-Hex-Rays passes
    {"chernobog_recover_indirect_regions", idc_recover_indirect_regions, args_ea_long,
     "chernobog_recover_indirect_regions(ea, flags)",
     "JSON: preview exact ownerless jump regions (0), create (1), allow orphan overlaps (3)"},
    {"chernobog_hikari_cfg", idc_hikari_cfg, args_none, "chernobog_hikari_cfg()",
     "Run Hikari ARM64 dispatch recovery and report its statistics"},
    {"chernobog_native_opaque", idc_native_opaque, args_none, "chernobog_native_opaque()",
     "Run pre-lifting opaque predicate resolution"},
    {"chernobog_native_analysis", idc_native_analysis, args_none, "chernobog_native_analysis()",
     "Run native IDA analysis enrichment and report its counters"},
    {"chernobog_native_stats", idc_native_stats, args_none, "chernobog_native_stats()",
     "Snapshot native analysis counters without running analysis"},
    {"chernobog_early_stats", idc_early_stats, args_none, "chernobog_early_stats()",
     "Cumulative early Hex-Rays pass counters"},

    // rax exploratory emulation
    {"chernobog_rax_explore", idc_rax_explore, args_ea, "chernobog_rax_explore(ea)",
     "Bounded synchronous exploration of one function"},
    {"chernobog_rax_result_name", idc_rax_result_name, args_long, "chernobog_rax_result_name(code)",
     "Name for a chernobog_rax_explore() result code"},
    {"chernobog_rax_fresh", idc_rax_fresh, args_ea, "chernobog_rax_fresh(ea)",
     "1 when exact evidence for this function is still current"},
    {"chernobog_rax_show", idc_rax_show, args_none, "chernobog_rax_show()",
     "Print the last evidence report"},
    {"chernobog_evidence_view", idc_evidence_view, args_ea, "chernobog_evidence_view(ea)",
     "Bounded JSON inspection snapshot, retaining explicitly stale observations"},
    {"chernobog_evidence_state", idc_evidence_state, args_ea, "chernobog_evidence_state(ea)",
     "Inspection identity and exact freshness without rebuilding the view"},
    {"chernobog_native_evidence", idc_native_evidence, args_ea, "chernobog_native_evidence(ea)",
     "Read-only native conclusions with current dependency and recognizer checks"},
    {"chernobog_native_condition_diagnostics", idc_native_condition_diagnostics, args_ea,
     "chernobog_native_condition_diagnostics(ea)",
     "Read-only bounded owned-function condition sites and model decisions; no proof publication"},
    {"chernobog_native_stream_preview", idc_native_stream_preview, args_ea,
     "chernobog_native_stream_preview(function_ea)",
     "Read-only AMD64 competing streams, conditional facts and certified copy repairs"},
    {"chernobog_native_region_facts", idc_native_region_facts, args_ea,
     "chernobog_native_region_facts(root_ea)",
     "Read-only root-scoped ownerless graph facts; preserves both direct successors and never publishes IDA edges"},
    {"chernobog_native_candidate_region", idc_native_candidate_region, args_ea,
     "chernobog_native_candidate_region(data_head_ea)",
     "Read-only conditional byte decode from one executable data head; never retypes IDA items or publishes edges"},
    {"chernobog_solver_evidence", idc_solver_evidence, args_ea, "chernobog_solver_evidence(ea)",
     "Actual bounded SMT queries/models; current IR applicability is not inferred"},
    {"chernobog_vm_regions", idc_vm_regions, args_ea, "chernobog_vm_regions(ea)",
     "Read-only local VM-region candidates; does not admit execution or semantic reuse"},
    {"chernobog_vm_summaries", idc_vm_summaries, args_ea, "chernobog_vm_summaries(ea)",
     "Explicit bounded normal-completion effect summaries; reuse requires UNSAT"},
    {"chernobog_vm_trace", idc_vm_trace, args_ea_long, "chernobog_vm_trace(ea, seed)",
     "Explicit bounded native-region capture across function owners; no function evidence publication"},
    {"chernobog_vm_trace_candidate", idc_vm_trace_candidate, args_ea_long,
     "chernobog_vm_trace_candidate(data_head_ea, seed)",
     "Synthetic bounded native capture from an explicit executable data head; conditional entry, no IDB retyping"},
    {"chernobog_vm_trace_candidate_input", idc_vm_trace_candidate_input, args_ea_long_str,
     "chernobog_vm_trace_candidate_input(data_head_ea, seed, input_json)",
     "Synthetic candidate capture with explicit bounded native input; no reachability or VM identity claim"},
    {"chernobog_vm_trace_candidate_shadow", idc_vm_trace_candidate_shadow, args_ea_long_str,
     "chernobog_vm_trace_candidate_shadow(root_ea, seed, local_file_path)",
     "Read-only synthetic x86-64 candidate capture over a caller-supplied bounded shadow; no runtime provenance or IDB mutation claim"},
    {"chernobog_vm_trace_candidate_shadow_use", idc_vm_trace_candidate_shadow_use,
     args_ea_long_str_str,
     "chernobog_vm_trace_candidate_shadow_use(root_ea, seed, local_file_path, use_json)",
     "Read-only bounded call-transfer register and NUL-terminated image-byte snapshot; caller-selected use contract, no callee semantics or runtime provenance claim"},
    {"chernobog_vm_trace_candidate_shadow_states", idc_vm_trace_candidate_shadow_states,
     args_ea_long_str,
     "chernobog_vm_trace_candidate_shadow_states(data_head_ea, seed, local_file_path)",
     "Read-only synthetic shadow capture with bounded register states at every entered instruction; no function evidence or VM identity claim"},
    {"chernobog_vm_trace_candidate_shadow_replay", idc_vm_trace_candidate_shadow_replay,
     args_ea_long_str, "chernobog_vm_trace_candidate_shadow_replay(data_head_ea, seed, entry_json)",
     "Read-only bounded x86-64 shadow replay from caller-supplied entry registers and stack; explicit stack pointer translation, no function evidence or VM identity claim"},
    {"chernobog_vm_trace_candidate_shadow_checkpoint", idc_vm_trace_candidate_shadow_checkpoint,
     args_ea_long_str,
     "chernobog_vm_trace_candidate_shadow_checkpoint(observed_pc, seed, entry_json)",
     "Read-only x86-64 shadow replay at a caller-observed unloaded executable checkpoint with an explicit 1..64 instruction budget; no callee-effect or runtime provenance proof"},
    {"chernobog_vm_trace_candidate_shadow_replay_memory",
     idc_vm_trace_candidate_shadow_replay_memory, args_ea_long_str,
     "chernobog_vm_trace_candidate_shadow_replay_memory(data_head_or_observed_tail_ea, seed, entry_json)",
     "Read-only bounded x86-64 replay with caller-supplied executable shadow, writable data and stack; an observed data-tail checkpoint requires explicit max_insns (1..4096); no function evidence or VM identity claim"},
    {"chernobog_vm_trace_owned_shadow_replay_memory", idc_vm_trace_owned_shadow_replay_memory,
     args_ea_long_str,
     "chernobog_vm_trace_owned_shadow_replay_memory(owned_code_head_ea, seed, entry_json)",
     "Read-only bounded x86-64 observed checkpoint at a loaded owned code head with explicit code, writable data, stack and instruction budget; interior heads require matching observed_pc; no function evidence or VM identity claim"},
    {"chernobog_vm_trace_input", idc_vm_trace_input, args_ea_long_str,
     "chernobog_vm_trace_input(ea, seed, input_json)",
     "Native-region capture with explicit scalar arguments and bounded initialized scratch objects"},
    {"chernobog_vm_trace_walk", idc_vm_trace_walk, args_ea_long_str,
     "chernobog_vm_trace_walk(ea, seed, input_json)",
     "Opt-in bounded continuation of observed native transfers; shared budgets, no logical VM ownership claim"},
    {"chernobog_vm_trace_check", idc_vm_trace_check, args_ea_long_str,
     "chernobog_vm_trace_check(ea, seed, input_json)",
     "Explicit native walk, instruction-entry samples and bounded local VM transition checks; separate capture scope"},
    {"chernobog_vm_trace_temporal", idc_vm_trace_temporal, args_ea_long_str_str,
     "chernobog_vm_trace_temporal(ea, seed, input_json, bindings_json)",
     "Explicit named ABI models and temporal observations across native owners; no function evidence publication"},
    {"chernobog_vm_trace_temporal_check", idc_vm_trace_temporal_check, args_ea_long_str_str,
     "chernobog_vm_trace_temporal_check(ea, seed, input_json, bindings_json)",
     "Explicit named-model native continuation with instruction-entry samples and bounded local VM transition checks"},
    {"chernobog_vm_temporal_strings", idc_vm_temporal_strings, args_ea_str_str,
     "chernobog_vm_temporal_strings(ea, input_json, bindings_json)",
     "Four-run named-model native string observations with immutable read witnesses and separate freshness lease"},
    {"chernobog_vm_temporal_prefix_strings", idc_vm_temporal_prefix_strings, args_ea_str_str,
     "chernobog_vm_temporal_prefix_strings(ea, input_json, bindings_json)",
     "Explicit completed-prefix string observations with retained incomplete execution and frontier bounds"},
    {"chernobog_vm_temporal_string_state", idc_vm_temporal_string_state, args_ea_str,
     "chernobog_vm_temporal_string_state(ticket, lease)",
     "Exact snapshot/profile/name revalidation for native string inspection; does not rerun execution"},
    {"chernobog_vm_states", idc_vm_states, args_ea, "chernobog_vm_states(ea)",
     "Fresh captured VM-role observations; partial states remain distinct, no execution admission"},
    {"chernobog_vm_transitions", idc_vm_transitions, args_ea, "chernobog_vm_transitions(ea)",
     "Explicit bounded local-model checks against complete captured transitions"},
    {"chernobog_solver_state", idc_solver_state, args_ea, "chernobog_solver_state(ea)",
     "Query identity and source-navigation state without formula/model copying"},
    {"chernobog_rax_cancel", idc_rax_cancel, args_none, "chernobog_rax_cancel()",
     "Stop queued runs at the next instruction boundary"},
    {"chernobog_rax_clear", idc_rax_clear, args_none, "chernobog_rax_clear()",
     "Discard the session and its published evidence"},
    {"chernobog_rax_summary", idc_rax_summary, args_ea, "chernobog_rax_summary(ea)",
     "Scope, provenance, and every evidence counter"},
    {"chernobog_rax_string_count", idc_rax_string_count, args_ea, "chernobog_rax_string_count(ea)",
     "Number of consensus runtime string witnesses"},
    {"chernobog_rax_string", idc_rax_string, args_ea_long, "chernobog_rax_string(ea, index)",
     "One runtime string witness by index"},
    {"chernobog_rax_use_string_count", idc_rax_use_string_count, args_ea,
     "chernobog_rax_use_string_count(ea)",
     "Number of current use-specific runtime string witnesses"},
    {"chernobog_rax_use_string", idc_rax_use_string, args_ea_long,
     "chernobog_rax_use_string(ea, index)",
     "One use-specific string with model and object provenance"},
    {"chernobog_rax_target_count", idc_rax_target_count, args_ea_ea,
     "chernobog_rax_target_count(ea, insn_ea)",
     "Number of observed targets for an indirect call/jump"},
    {"chernobog_rax_target", idc_rax_target, args_ea_ea_long,
     "chernobog_rax_target(ea, insn_ea, index)", "One observed indirect target by index"},
    {"chernobog_rax_branch", idc_rax_branch, args_ea_ea_long,
     "chernobog_rax_branch(ea, insn_ea, expected_taken)",
     "Cross-check a universal branch claim against observations"},

    // MBA rule registry
    {"chernobog_rule_stats", idc_rule_stats, args_none, "chernobog_rule_stats()",
     "Registry size, verification outcome, and match counters"},
    {"chernobog_rule_count", idc_rule_count, args_none, "chernobog_rule_count()",
     "Number of registered MBA rules"},
    {"chernobog_rule_name", idc_rule_name, args_long, "chernobog_rule_name(index)",
     "Name of a registered rule by index"},
    {"chernobog_rule_patterns", idc_rule_patterns, args_none, "chernobog_rule_patterns()",
     "Bounded certified matcher templates and SDK tags"},
    {"chernobog_rule_inputs", idc_rule_inputs, args_none, "chernobog_rule_inputs()",
     "Bounded actual matcher inputs and local predecessor suffixes"},
    {"chernobog_rule_hits", idc_rule_hits, args_str, "chernobog_rule_hits(name)",
     "Hit count for one rule; -1 when the name is unknown"},
    {"chernobog_rule_reset_stats", idc_rule_reset_stats, args_none, "chernobog_rule_reset_stats()",
     "Reset per-rule hit counters"},
};

template <typename Visit> void for_each_entry(Visit visit)
{
    for (const idc_entry_t &entry : idc_entries)
        visit(entry);
    for (size_t at = 0; at < trace_entry_count; ++at)
        visit(trace_entries[at]);
    for (size_t at = 0; at < symbolic_entry_count; ++at)
        visit(symbolic_entries[at]);
}

error_t idaapi idc_help(idc_value_t *, idc_value_t *r)
{
    qstring text("Chernobog IDC functions:\n");
    for_each_entry([&](const idc_entry_t &entry)
                   { text.cat_sprnt("  %-50s %s\n", entry.signature, entry.summary); });
    text.append("\nAddress arguments accept any address inside a function. Numeric\n"
                "entry points return 0 or -1 on failure and string entry points\n"
                "return \"\"; object results carry an 'ok' or 'available' attribute.\n"
                "Functions for traces return JSON, with an 'error' on failure, and\n"
                "their options are JSON objects that can be left out.\n");
    r->set_string(text);
    return eOk;
}

// Functions actually accepted by the interpreter, which is what the status
// object and the startup banner report.
size_t registered_functions = 0;
// What the interpreter uses for arguments that a script leaves out.
std::vector<std::vector<idc_value_t>> default_arguments;

void register_functions()
{
    if (registered_functions != 0)
        return;
    for_each_entry(
        [](const idc_entry_t &entry)
        {
            std::vector<idc_value_t> &defaults = default_arguments.emplace_back();
            if (entry.has_defaults)
                for (const char *type = entry.args; *type; ++type)
                    defaults.push_back(*type == VT_STR ? idc_value_t("") : idc_value_t());
            ext_idcfunc_t descriptor;
            descriptor.name = entry.name;
            descriptor.fptr = entry.handler;
            descriptor.args = entry.args;
            descriptor.defvals = defaults.empty() ? nullptr : defaults.data();
            descriptor.ndefvals = int(defaults.size());
            descriptor.flags = EXTFUN_BASE;
            if (add_idc_func(descriptor))
                ++registered_functions;
            else
                msg("[chernobog][idc] Could not register %s\n", entry.name);
        });
}

void unregister_functions()
{
    if (registered_functions == 0)
        return;
    for_each_entry([](const idc_entry_t &entry) { del_idc_func(entry.name); });
    default_arguments.clear();
    registered_functions = 0;
}

} // namespace

//--------------------------------------------------------------------------
// Public entry points
//--------------------------------------------------------------------------
std::string runtime_option(const char *name)
{
    qstring value;
    const char *variable = resolve_option(name);
    if (variable != nullptr)
        qgetenv(variable, &value);
    return value.c_str();
}

bool set_runtime_option(const char *name, const char *value)
{
    const char *variable = resolve_option(name);
    if (variable == nullptr || value == nullptr)
        return false;
    if (!qsetenv(variable, value))
    {
        msg("[chernobog][idc] Could not set %s\n", variable);
        return false;
    }
    if (streq(variable, "CHERNOBOG_AUTO"))
    {
        Host *host = current_host();
        if (host != nullptr)
            host->set_auto_mode(option_is_true(variable));
    }
    else if (streq(variable, "CHERNOBOG_VERBOSE"))
    {
        deobf::set_verbose(option_is_true(variable));
    }
    else if (streq(variable, "CHERNOBOG_WRITABLE_CONST") ||
             streq(variable, "CHERNOBOG_DEAD_GLOBAL_STORES"))
    {
        global_const_handler_t::reload_options();
    }
    if (strncmp(variable, "CHERNOBOG_RAX_", sizeof("CHERNOBOG_RAX_") - 1) == 0)
        hybrid::hybrid_reload_config();
    return true;
}

bool runtime_auto_mode()
{
    Host *host = current_host();
    return host != nullptr && host->auto_mode();
}

bool clear_runtime_state()
{
    Host *host = current_host();
    if (host == nullptr)
    {
        chernobog_clear_all_tracking();
        return false;
    }
    host->clear_state();
    return true;
}

bool install(Host *host)
{
    if (host == nullptr)
        return false;
    register_functions();
    // A partial table would leave scripts calling undefined functions, so
    // report failure and keep whatever did register for diagnosis.
    if (registered_functions != qnumber(idc_entries) + trace_entry_count + symbolic_entry_count)
        return false;
    const auto previous = hosts().find(host->database_context());
    if (previous == hosts().end() || previous->second != host)
        hybrid::solver_inspection_remove(host->database_context());
    hosts()[host->database_context()] = host;
    hybrid::solver_inspection_install(host->database_context());
    warbird::install(host->database_context());
    return true;
}

void uninstall(Host *host)
{
    if (host == nullptr)
        return;
    const auto found = hosts().find(host->database_context());
    // A database context can be reused after close/open; only remove the
    // binding when it still points at this host.
    if (found != hosts().end() && found->second == host)
    {
        hybrid::solver_inspection_remove(host->database_context());
        warbird::uninstall(host->database_context());
        symbolic::close_views(host->database_context());
        trace::ida::close(host->database_context());
        hosts().erase(found);
    }
    if (hosts().empty())
        unregister_functions();
}

size_t function_count() { return registered_functions; }

} // namespace chernobog::idc
