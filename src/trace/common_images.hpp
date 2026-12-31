#pragma once
#include "mapping.hpp"

namespace chernobog::trace
{
// A recording that is compared with others. Both must outlive the comparison.
struct ComparedRecording
{
    const Store *store = nullptr;
    // Tells where the program of a database is. Can be null.
    const Mapping *mapping = nullptr;
};

// The images of several recordings. Copies of the same file are one image, wherever
// they were loaded.
class CommonImages
{
  public:
    struct Image
    {
        // Of the first copy. It is empty for a program of which only the address is
        // known.
        rxt::Module module;
        // Why its copies in several recordings are the same file: the weakest reason.
        // It is `none` when only one recording has it, or when only mappings say so.
        Match match = Match::none;
        // Whether mappings say that it is the program of the database.
        bool is_program = false;
        // Whether each recording has it.
        std::vector<bool> is_present;
        // Positions in `History::images` for each recording.
        std::vector<std::vector<uint32_t>> copies;
    };

    // Files with equal names are only taken for the same image when `by_name` is set.
    CommonImages(const std::vector<ComparedRecording> &recordings, bool by_name,
                 Progress *progress = nullptr);

    const std::vector<Image> &list() const { return images_; }
    // Position in `list` of a position in `History::images`.
    uint32_t find(size_t recording, uint32_t image) const { return numbers_[recording][image]; }
    // Position of the program of the database.
    const std::optional<uint32_t> &program() const { return program_; }
    // Where the database has an address of an image. `offset` is relative to its base.
    // Nothing for other images than the program.
    std::optional<uint64_t> database_address(uint32_t image, uint64_t offset) const
    {
        return program_ == image ? std::optional(database_base_ + offset) : std::nullopt;
    }
    // Where the database has the start of the program.
    uint64_t database_base() const { return database_base_; }

  private:
    // The image of which a module is a copy, and why.
    std::pair<uint32_t, Match> find_same(const rxt::Module &module, bool by_name);

    std::vector<Image> images_;
    // Every module of an image that differs from the others.
    std::vector<std::vector<rxt::Module>> modules_;
    std::vector<std::vector<uint32_t>> numbers_;
    std::optional<uint32_t> program_;
    uint64_t database_base_ = 0;
};
// Why two modules are taken for the same file.
Match match_modules(const rxt::Module &one, const rxt::Module &other);
} // namespace chernobog::trace
