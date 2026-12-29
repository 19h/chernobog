#pragma once
#include "bytes.hpp"
#include <filesystem>
#include <memory>

namespace chernobog::trace
{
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
