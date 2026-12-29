#pragma once
#include "recording.hpp"

namespace chernobog::trace::rxt
{
// The SHA-256 of a canonical serialization of everything that a recording
// restores. Two readers agree about a recording when their digests agree. The
// specification of the format defines the serialization.
Digest transcript_digest(const Recording &recording);
} // namespace chernobog::trace::rxt
