#pragma once
#include "../requests.hpp"

class func_t;

namespace chernobog::trace::ida
{
DatabaseFunction describe_function(func_t *function);

// The current database of IDA. Everything runs in the main thread.
class CurrentDatabase : public DatabaseReader
{
  public:
    // Looks at the program as it is now. What cannot change is read only once.
    const DatabaseImage &describe();
    DatabaseCode read(uint64_t address, size_t size) override;
    std::vector<DatabaseFunction> functions() override;
    std::string name(uint64_t address) override;
    std::optional<uint64_t> find(const std::string &name) override;
    std::optional<Prototype> prototype(uint64_t address) override;
    FunctionText read_text(uint64_t address) override;
    ClaimCollection claims(const std::vector<uint64_t> &functions, bool decompiles) override;
    Priorities *priorities() override;

    // The file of the database.
    static std::string path();
    // Those that recordings of its code can have. A processor for 64-bit ARM
    // also runs the code of older ones.
    static std::vector<rxt::Isa> instruction_sets();

  private:
    DatabaseImage image_;
    bool is_known_ = false;
};
} // namespace chernobog::trace::ida
