#include "compared_texts.hpp"
#include "text_uses.hpp"
#include <map>
#include <tuple>

namespace chernobog::trace
{
namespace
{
// What makes two texts the same one.
struct TextKey
{
    std::string bytes;
    TextEncoding encoding = TextEncoding::utf8;
    uint64_t size = 0;

    bool operator<(const TextKey &other) const
    {
        return std::tie(bytes, encoding, size) < std::tie(other.bytes, other.encoding, other.size);
    }
};
} // namespace

TextComparison compare_texts(const CommonPlaces &places,
                             const std::array<std::vector<ComparedPart>, 2> &sides,
                             Progress *progress)
{
    TextComparison result;
    std::map<TextKey, ComparedText> found;
    for (size_t side = 0; side < 2; ++side)
        for (uint32_t number = 0; number < sides[side].size(); ++number)
        {
            const ComparedPart &part = sides[side][number];
            const Store &store = places.store(part.recording);
            const Texts &texts = store.texts(progress);
            result.is_limited[side] = result.is_limited[side] || texts.is_limited();
            std::optional<TextUses> uses;
            if (!(part.filter == Filter()))
                uses.emplace(store, TextChoice{part.filter, std::nullopt}, progress);
            std::map<TextKey, PartCount> counts;
            for (size_t at = 0; at < texts.list().size(); ++at)
            {
                Progress::check(progress);
                const Text &text = texts.list()[at];
                const std::optional<uint64_t> event = uses ? uses->event(at) : text.first;
                if (!event)
                    continue;
                const Bytes bytes = texts.bytes(text);
                TextKey key{std::string(reinterpret_cast<const char *>(bytes.data), bytes.size),
                            text.encoding, text.size};
                ComparedText &entry = found[key];
                if (entry.text.empty())
                    entry.text = texts.read(text);
                counts[std::move(key)].add(1, *event, text.address);
            }
            for (const auto &[key, count] : counts)
                found[key].sides[side].add(number, count);
        }
    result.texts.reserve(found.size());
    for (auto &[key, text] : found)
    {
        text.encoding = key.encoding;
        text.size = key.size;
        for (size_t side = 0; side < 2; ++side)
            text.sides[side].finish(sides[side].size());
        result.texts.push_back(std::move(text));
    }
    return result;
}
} // namespace chernobog::trace
