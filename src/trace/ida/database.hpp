#pragma once
#include "../requests.hpp"

namespace chernobog::trace::ida
{
// The current database of IDA. Everything runs in the main thread.
class CurrentDatabase : public DatabaseReader
{
  public:
    // Looks at the program as it is now. What cannot change is read only once.
    const DatabaseImage &describe();
    DatabaseCode read(uint64_t address, size_t size) override;

    // The file of the database.
    static std::string path();

  private:
    DatabaseImage image_;
    bool is_known_ = false;
};
} // namespace chernobog::trace::ida
