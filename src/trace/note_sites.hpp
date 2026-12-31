#pragma once
#include "notes.hpp"

// Where a recording has what the sites of a text are about.
namespace chernobog::trace
{
// What the database has at the instructions of the sites, by their address.
std::map<uint64_t, DatabaseCode> read_code(const FunctionText &text, DatabaseReader &database);

class SiteProbes
{
  public:
    // Probes whose values belong together. They have the position of the group as their
    // number.
    struct Group
    {
        // Position in the text.
        size_t site;
        // Positions of the first probe and behind the last one.
        size_t begin, end;
    };

    // For the sites that the mode wants.
    SiteProbes(const NoteOrder &order, const LoadedRecording &recording);

    const std::vector<Probe> &probes() const { return probes_; }
    const std::vector<Group> &groups() const { return groups_; }
    // For each site, why the recording cannot tell anything, or empty.
    const std::vector<std::string> &obstacles() const { return obstacles_; }

  private:
    void add(size_t number, const Site &site);
    void add_place(size_t number, const Site &site);
    void add_probe(size_t number, uint64_t address, ValuePlace place);

    const NoteOrder &order_;
    const LoadedRecording &recording_;
    std::vector<Probe> probes_;
    std::vector<Group> groups_;
    std::vector<std::string> obstacles_;
};

// The code of the text that ran, with addresses of the database.
std::vector<CoveredCode> find_coverage(const FunctionText &text, const LoadedRecording &recording,
                                       const FilterOrder &filter, Progress *progress);

// The result of a condition when one of its jumps went to an address of the database. Nothing
// when this does not decide it.
std::optional<bool> find_result(const Site &site, const std::optional<uint64_t> &target);
} // namespace chernobog::trace
