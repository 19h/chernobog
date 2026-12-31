#pragma once
#include "query.hpp"
#include <string>

namespace chernobog::trace
{
// The program that a database describes.
struct DatabaseImage
{
    rxt::ImageFormat format = rxt::ImageFormat::unknown;
    // Name of the file without its directory.
    std::string name;
    // SHA-256 of the file.
    std::optional<Digest> digest;
    // As in `rxt::Module::identity`. It can be empty.
    std::vector<uint8_t> identity;
    // Instruction sets of recordings that can have run its code.
    std::vector<rxt::Isa> isas;
    // Address of the first byte in the database, and the bytes from there to
    // the last one.
    uint64_t base = 0, size = 0;

    bool operator==(const DatabaseImage &other) const
    {
        return format == other.format && name == other.name && digest == other.digest &&
               identity == other.identity && isas == other.isas && base == other.base &&
               size == other.size;
    }
};

enum class MappingState : uint8_t
{
    // Nothing in the recording is known to be the program of the database.
    unmapped,
    // The program ran in several contexts, and none of them was chosen.
    ambiguous,
    // The user says that it is the program.
    manual,
    // The recorded image is that of the database.
    verified,
    // It was mapped, but the recording is no longer what it was.
    stale
};

// Why an image is taken for the program of the database.
enum class Match : uint8_t
{
    none,
    // Another file can have the same name.
    name,
    // Build ID, UUID, or the identity of the debug information. The file can
    // have been changed later.
    identity,
    // The same file.
    digest
};
// Null for `none`.
const char *name_of(Match match);

// An address space in which the program can be found.
struct Candidate
{
    // Position in `History::spaces`. Missing when it is the same program for
    // all of them, such as a kernel, or when the recording does not tell.
    std::optional<uint32_t> space;
    // Positions in `History::images`. There are several when it was loaded
    // more than once. Empty when only an address is known.
    std::vector<uint32_t> images;
    // How many of its instructions were recorded.
    uint64_t instructions = 0;
};

// What the user has decided.
struct MappingChoice
{
    // The images that are the program, although the recording does not prove it.
    std::vector<uint32_t> images;
    // Or where its first byte was, for a recording that does not name images.
    std::optional<uint64_t> base;
    // The address spaces that are wanted out of several candidates, by their
    // position in `History::spaces`, or all candidates.
    std::vector<uint32_t> spaces;
    bool wants_all = false;

    bool is_manual() const { return !images.empty() || base; }
    bool is_automatic() const { return *this == MappingChoice(); }
    bool operator==(const MappingChoice &other) const
    {
        return images == other.images && base == other.base && spaces == other.spaces &&
               wants_all == other.wants_all;
    }
};

// Connects the addresses of a database with a recording. The store must outlive
// it. It does not change, so that a new one is made for another choice or when
// the program was moved in the database.
class Mapping
{
  public:
    // Throws std::invalid_argument when the choice does not fit the recording,
    // and Cancelled.
    Mapping(const Store &store, DatabaseImage database, MappingChoice choice = {},
            Progress *progress = nullptr);

    MappingState state() const { return state_; }
    // Whether the addresses of the database have a meaning in the recording.
    bool is_usable() const
    {
        return state_ == MappingState::manual || state_ == MappingState::verified;
    }
    // Suspends everything that depends on the mapping.
    void set_stale() { state_ = MappingState::stale; }

    // The strongest match. With a choice of images, that of the weakest one.
    Match match() const { return match_; }
    // Images that match, also when they are only suggested because of their
    // name. Positions in `History::images`.
    const std::vector<uint32_t> &images() const { return images_; }
    // Every place where the program ran, or could have run if it did not. They
    // ascend by their address space.
    const std::vector<Candidate> &candidates() const { return candidates_; }
    // Positions in `candidates` of those that are used.
    const std::vector<size_t> &selected() const { return selected_; }
    const DatabaseImage &database() const { return database_; }
    const MappingChoice &choice() const { return choice_; }
    // Why nothing can be mapped, for people. Empty when it is usable.
    std::string problem() const;

    // Selects what ran at addresses of the database, both included. Nothing
    // when the mapping is not usable or the program does not have them.
    std::optional<Filter> filter(uint64_t first, uint64_t last) const;
    // Selects everything that ran in the program.
    std::optional<Filter> filter() const;
    // The address of the database for one that `find_coverage` found with a
    // filter from here.
    uint64_t address_of(uint64_t covered) const
    {
        return database_.base + (choice_.base ? covered - *choice_.base : covered);
    }
    // Where the instruction is in the database. Nothing when it ran elsewhere.
    std::optional<uint64_t> find_address(const Execution &execution, const Setting &setting) const
    {
        return find_address(execution, setting, execution.form->address);
    }
    // The same for another address that means something to the instruction, such
    // as where it goes.
    std::optional<uint64_t> find_address(const Execution &execution, const Setting &setting,
                                         uint64_t address) const
    {
        return find_address(execution.lane, execution.instruction, setting.space, address);
    }
    // The same for an instruction of a lane that runs in this space.
    std::optional<uint64_t> find_address(uint32_t lane, uint64_t instruction,
                                         const std::optional<uint32_t> &space,
                                         uint64_t address) const;
    // Where the instruction finds what the database has at an address. Nothing
    // when the program is not loaded there.
    std::optional<uint64_t> find_recorded(const Execution &execution, const Setting &setting,
                                          uint64_t address) const;

  private:
    void find_images();
    void check_choice() const;
    void find_candidates(Progress *progress);
    void add_spaces(const std::vector<uint32_t> &images, Progress *progress);
    void select();
    bool is_selected_space(const std::optional<uint32_t> &space) const;
    // Selects the program without a look at the address spaces.
    Filter whole(const std::vector<uint32_t> &images) const;

    const Store &store_;
    const History &history_;
    DatabaseImage database_;
    MappingChoice choice_;
    MappingState state_ = MappingState::unmapped;
    Match match_ = Match::none;
    std::vector<uint32_t> images_;
    std::vector<Candidate> candidates_;
    std::vector<size_t> selected_;
    // The images of the selected candidates.
    std::vector<uint32_t> selected_images_;
    // Whether an address space has to be compared, too.
    bool depends_on_space_ = false;
};

// Whether operating systems use the address for the kernel, which every address
// space of a machine has.
bool is_shared_half(rxt::Isa isa, uint64_t address);

// The part of a path behind its directories, for every system.
std::string file_name(const std::string &path);
// How well an image of a recording fits a database.
Match match_image(const rxt::Module &module, const DatabaseImage &database);

// How a recorded instruction compares with the database at its address. Only
// what is the same can be attributed to the source that the database shows.
enum class CodeMatch : uint8_t
{
    same,
    // Only bytes differ that depend on where the program is loaded.
    relocated,
    different,
    // The recording or the database does not have the bytes.
    unknown
};

// `is_fixed` tells for each byte of the database whether the loader changes it.
// It can be shorter when no other byte does.
CodeMatch compare_code(const rxt::List<uint8_t> &recorded, const std::vector<uint8_t> &database,
                       const std::vector<bool> &is_fixed = {});
} // namespace chernobog::trace
