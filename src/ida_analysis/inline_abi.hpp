#pragma once

class codegen_t;
class mba_t;

namespace chernobog::ida_analysis
{
// Rebind frame addresses and retain native callee saves in outlined AMD64 code.
int preserve_inlined_abi(codegen_t *codegen, int source, int first, int last);
void remove_dead_inline_addresses(mba_t *mba);
}
