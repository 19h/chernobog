#pragma once
#include "model.hpp"
#include "symbolic/prove/question.hpp"
#include "symbolic/prove/search.hpp"
#include <chrono>

// Which ways out of the nodes of a model execution can take. Z3 answers what the rules for terms
// do not tell, such as that x * (x + 1) is always even.
namespace chernobog::symbolic
{
struct WayOptions
{
    // For each question.
    Limits limits;
    // For all questions of a function. The answer to what is left is `unknown`.
    std::chrono::milliseconds most{2000};
    // Questions with more terms have the answer `unknown`.
    size_t most_terms = 20000;
    // How many terms are calculated to find a solution before Z3 gets a question.
    size_t most_searched = 200000;
    // Gets a line for each question.
    std::function<void(const std::string &line)> explain;
};

class Ways
{
  public:
    explicit Ways(const WayOptions &options);

    // Asks about every way that has a condition, also those that the code calls impossible. The
    // same question is asked only once, also when it comes from another model.
    //
    // After the deadline of the model, the answers that are left are `unknown`.
    void ask(Model &model);

    struct Way
    {
        uint32_t node = 0;
        // The place in `Block::targets`, or `leaves`.
        uint32_t way = 0;
        static constexpr uint32_t leaves = ~uint32_t(0);

        bool operator<(const Way &other) const
        {
            return node != other.node ? node < other.node : way < other.way;
        }
    };
    // For all ways of the last model that have a condition.
    const std::map<Way, Answer> &answers() const { return answers_; }
    // How many questions Z3 got until now.
    size_t count() const { return asked_; }

  private:
    using Clock = std::chrono::steady_clock;

    WayOptions options_;
    Search search_;
    Clock::duration used_{};
    std::map<Way, Answer> answers_;
    // By everything that is in the question.
    std::unordered_map<std::string, Answer> known_;
    size_t asked_ = 0;
};
} // namespace chernobog::symbolic
