#include "common_images.hpp"
#include <algorithm>

namespace chernobog::trace
{
Match match_modules(const rxt::Module &one, const rxt::Module &other)
{
    DatabaseImage image;
    image.format = other.format;
    image.name = file_name(other.path);
    image.digest = other.digest;
    image.identity = other.identity;
    return match_image(one, image);
}

std::pair<uint32_t, Match> CommonImages::find_same(const rxt::Module &module, bool by_name)
{
    std::pair<uint32_t, Match> best(0, by_name ? Match::none : Match::name);
    for (uint32_t number = 0; number < images_.size(); ++number)
        for (const rxt::Module &copy : modules_[number])
            if (const Match match = match_modules(module, copy); match > best.second)
                best = {number, match};
    if (best.second > (by_name ? Match::none : Match::name))
        return best;
    images_.emplace_back().module = module;
    modules_.emplace_back();
    return {uint32_t(images_.size() - 1), Match::none};
}

CommonImages::CommonImages(const std::vector<ComparedRecording> &recordings, bool by_name,
                           Progress *progress)
    : numbers_(recordings.size())
{
    // The program comes first, whatever its copies are called.
    std::vector<std::vector<uint32_t>> programs(recordings.size());
    for (size_t recording = 0; recording < recordings.size(); ++recording)
    {
        const Mapping *const mapping = recordings[recording].mapping;
        if (!mapping || !mapping->is_usable())
            continue;
        if (!program_)
        {
            program_ = 0;
            // All mappings of a session are for the same database.
            database_base_ = mapping->database().base;
            images_.emplace_back().is_program = true;
            modules_.emplace_back();
        }
        programs[recording] = mapping->images();
        images_[0].is_present.resize(recordings.size());
        images_[0].is_present[recording] = true;
    }
    for (size_t recording = 0; recording < recordings.size(); ++recording)
    {
        const std::vector<LoadedImage> &list =
            recordings[recording].store->history(progress).images();
        const std::vector<uint32_t> &program = programs[recording];
        for (uint32_t number = 0; number < list.size(); ++number)
        {
            Progress::check(progress);
            const rxt::Module &module = list[number].module;
            const bool is_program =
                std::find(program.begin(), program.end(), number) != program.end();
            const auto [image, match] =
                is_program ? std::pair(*program_, Match::none) : find_same(module, by_name);
            Image &entry = images_[image];
            if (modules_[image].empty())
                entry.module = module;
            if (std::none_of(modules_[image].begin(), modules_[image].end(),
                             [&](const rxt::Module &copy)
                             {
                                 return copy.path == module.path && copy.digest == module.digest &&
                                        copy.identity == module.identity;
                             }))
                modules_[image].push_back(module);
            if (match != Match::none)
                entry.match = entry.match == Match::none ? match : std::min(entry.match, match);
            entry.is_present.resize(recordings.size());
            entry.is_present[recording] = true;
            entry.copies.resize(recordings.size());
            entry.copies[recording].push_back(number);
            numbers_[recording].push_back(image);
        }
    }
    for (Image &image : images_)
    {
        image.copies.resize(recordings.size());
        if (std::count(image.is_present.begin(), image.is_present.end(), true) == 1)
            image.match = Match::none;
    }
}
} // namespace chernobog::trace
