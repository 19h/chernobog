#pragma once
#include "database.hpp"
#include <vector>

namespace chernobog::trace
{
// What the user says about recordings, and which of them belong to a database.
// Nothing here can be made again, so that it is not in the cache: whoever
// empties the cache keeps it. It has no contents of recordings.
//
// Several processes can use the same file. An object belongs to one thread at a
// time. Every function throws StorageError.
class Workspace
{
  public:
    // The environment variable CHERNOBOG_TRACE_WORKSPACE, or a file where the
    // system keeps data of this user.
    static std::filesystem::path default_file();

    // The file is made when something is stored in it.
    explicit Workspace(std::filesystem::path file) : file_(std::move(file)) {}

    // Belongs to the contents of a recording, wherever it is attached.
    struct Labels
    {
        std::string name, notes;
        std::vector<std::string> tags;

        bool empty() const { return name.empty() && notes.empty() && tags.empty(); }
    };
    // `key` is that of `key_of`.
    Labels labels(const std::string &key);
    void set_labels(const std::string &key, const Labels &labels);

    // A recording that is attached to a database.
    struct Attachment
    {
        // Where it was, and what it was. The key is empty when nobody could
        // read it yet.
        std::string path, key;
        bool is_active = false;
        // JSON for the session.
        std::string choice, scope;
    };
    // `database` names the file of a database.
    std::vector<Attachment> attachments(const std::string &database);
    // Replaces all of them.
    void set_attachments(const std::string &database, const std::vector<Attachment> &attachments);

    // A file that is attached to one database or more.
    struct Recording
    {
        std::string path, key;
        uint64_t databases = 0;
    };
    // In ascending order of their paths.
    std::vector<Recording> recordings();

  private:
    // Brings an older file up to date. Nothing when there is no file to read.
    std::optional<Database> open(Database::Access access);

    std::filesystem::path file_;
};
} // namespace chernobog::trace
