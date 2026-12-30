#pragma once
#include "bytes.hpp"
#include <filesystem>
#include <fstream>
#include <memory>

namespace chernobog::trace
{
// A file that gets its name when it is complete. Before that, ".partial" is
// appended, so that a failure leaves nothing behind that looks complete. All
// functions throw std::system_error.
class NewFile
{
  public:
    explicit NewFile(std::filesystem::path target);
    // Removes the file unless it was committed.
    ~NewFile();
    NewFile(const NewFile &) = delete;
    NewFile &operator=(const NewFile &) = delete;

    void write(Bytes bytes);
    // Replaces an older file of the same name.
    void commit();

  private:
    void check() const;

    std::filesystem::path target_, partial_;
    std::ofstream file_;
    bool committed_ = false;
};

// The contents of a file, read by the system where they are used. They must
// not be shortened while they are open.
class MappedFile
{
  public:
    // Throws std::system_error.
    static std::shared_ptr<const MappedFile> open(const std::filesystem::path &path);
    ~MappedFile();
    MappedFile(const MappedFile &) = delete;
    MappedFile &operator=(const MappedFile &) = delete;

    Bytes bytes() const { return bytes_; }

  private:
    explicit MappedFile(Bytes bytes) : bytes_(bytes) {}

    Bytes bytes_;
};
} // namespace chernobog::trace
