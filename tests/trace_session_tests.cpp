// The recordings of a database: loading them in the background, what is kept
// between sessions, and the answers for scripts.
#include "trace/json.hpp"
#include "trace/overlay.hpp"
#include "trace/requests.hpp"
#include "trace/rxt/writer.hpp"

#include <cstdio>
#include <fstream>
#include <map>
#include <thread>

using namespace chernobog::trace;
namespace fs = std::filesystem;

namespace
{
int failures = 0;

void check(bool condition, const std::string &description)
{
    if (condition)
        return;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
}

void check_text(const std::string &found, const std::string &wanted, const std::string &description)
{
    if (found == wanted)
        return;
    std::fprintf(stderr, "FAIL: %s\n  found  %s\n  wanted %s\n", description.c_str(), found.c_str(),
                 wanted.c_str());
    ++failures;
}

template <typename Error, typename Action> std::string message_of(Action action)
{
    try
    {
        action();
    }
    catch (const Error &error)
    {
        return error.what();
    }
    return "";
}

// ---- JSON and options ----

void test_json()
{
    const auto same = [](const std::string &text, const std::string &wanted)
    { check_text(parse_json(text).json(), wanted, "JSON " + text); };
    same(" null ", "null");
    same("[true, false,null , 0,18446744073709551615]", "[true,false,null,0,18446744073709551615]");
    same("{\"b\" : [ ] , \"a\":{ }}", R"({"b":[],"a":{}})");
    same("[0.000,12.034 , 18446744073709551.615]", "[0.000,12.034,18446744073709551.615]");
    same(R"("a\"\\\/\b\f\n\r\t")", R"("a\"\\/\u0008\u000c\u000a\u000d\u0009")");
    same(R"("\u0041\u00e9\u20AC\uD83D\ude00")", "\"A\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\"");
    same("\"\xc3\xa9\"", "\"\xc3\xa9\"");
    check_text(Value::text("a\xe9\\").json(), R"("a?\\")", "text in another encoding");

    for (const std::string &wrong : {std::string(),
                                     std::string(" "),
                                     std::string("nul"),
                                     std::string("1 2"),
                                     std::string("-1"),
                                     std::string("1.5"),
                                     std::string("1."),
                                     std::string("1.5000"),
                                     std::string("1.500e1"),
                                     std::string("18446744073709551.616"),
                                     std::string("1e3"),
                                     std::string("01"),
                                     std::string("18446744073709551616"),
                                     std::string("[1,]"),
                                     std::string("[1"),
                                     std::string("{\"a\":1,\"a\":2}"),
                                     std::string("{a:1}"),
                                     std::string("{\"a\" 1}"),
                                     std::string("{\"a\":1"),
                                     std::string("\"a"),
                                     std::string("\"\\x\""),
                                     std::string("\"\\"),
                                     std::string("\"\\u12\""),
                                     std::string("\"\\ud800\""),
                                     std::string("\"\\ud800\\u0041\""),
                                     std::string("\"\\udc00\""),
                                     std::string("\"\n\""),
                                     std::string("\"\xff\""),
                                     std::string(1000, '['),
                                     std::string("\"a\0\"", 4)})
        check(!message_of<std::invalid_argument>([&] { parse_json(wrong); }).empty(),
              "JSON is refused: " + wrong.substr(0, 20));
    check_text(message_of<std::invalid_argument>([] { parse_json("{\"a\":x}"); }),
               "JSON, character 6: this is not a value", "JSON tells where it is wrong");
}

void test_options()
{
    Options options(R"({"yes":true,"no":false,"none":null,"number":7,"address":"0x10","text":"t",
        "one":3,"many":[1,"0x2"],"ranges":["0x10:0x20",5],"events":"2:9","texts":["a","b"]})");
    check(options.flag("yes") && !options.flag("no") && !options.flag("none") &&
              !options.flag("missing"),
          "flags");
    check(options.number("number") == 7u && options.number("address") == 16u &&
              !options.number("none") && !options.number("missing"),
          "numbers");
    check(options.text("text") == "t" && !options.text("missing"), "text");
    check(options.positions("one") == std::vector<uint32_t>{3} &&
              options.positions("many") == std::vector<uint32_t>{1, 2} &&
              options.positions("none").empty(),
          "lists of numbers");
    const std::vector<AddressRange> ranges = options.addresses("ranges");
    check(ranges.size() == 2 && ranges[0].first == 0x10 && ranges[0].last == 0x1f &&
              ranges[1].first == 5 && ranges[1].last == 5,
          "lists of addresses");
    check(options.events("events") == std::make_pair(uint64_t(2), uint64_t(9)) &&
              !options.events("missing"),
          "events");
    check(parse_events("5:") == std::make_pair(uint64_t(5), ~uint64_t(0)) &&
              parse_events(":0x5") == std::make_pair(uint64_t(0), uint64_t(5)) &&
              !parse_events("5") && !parse_events("5:5") && !parse_events("a:"),
          "ranges of events that are open");
    check(options.has("texts") && !options.has("none") && !options.has("missing"),
          "whether there is an option");
    check_text(message_of<std::invalid_argument>([&] { options.finish(); }),
               "there is no option \"texts\"", "an option that nobody asked for");
    check(options.texts("texts") == std::vector<std::string>{"a", "b"}, "lists of texts");
    options.finish();

    const auto refused = [](const std::string &value, auto take)
    {
        Options wrong("{\"a\":" + value + "}");
        return !message_of<std::invalid_argument>([&] { take(wrong); }).empty();
    };
    check(refused("1", [](Options &o) { o.flag("a"); }) &&
              refused("\"x\"", [](Options &o) { o.number("a"); }) &&
              refused("true", [](Options &o) { o.number("a"); }) &&
              refused("1", [](Options &o) { o.text("a"); }) &&
              refused("4294967296", [](Options &o) { o.positions("a"); }) &&
              refused("[[1]]", [](Options &o) { o.positions("a"); }) &&
              refused("\"0x20:0x10\"", [](Options &o) { o.addresses("a"); }) &&
              refused("[1]", [](Options &o) { o.texts("a"); }) &&
              refused("\"5\"", [](Options &o) { o.events("a"); }),
          "options of the wrong kind");
    check(!message_of<std::invalid_argument>([] { Options("[]"); }).empty(), "a list of options");
    Options("").finish();
    Options("null").finish();
    check(!parse_number("") && !parse_number("0x") && !parse_number("1a") && !parse_number("-1") &&
              parse_number("0XfF") == 255u && parse_number("0xffffffffffffffff") == ~uint64_t(0) &&
              !parse_number("0x10000000000000000"),
          "numbers in text");
}

// ---- The workspace ----

struct Place
{
    explicit Place(const fs::path &directory) : root(directory)
    {
        fs::remove_all(root);
        fs::create_directories(root);
    }
    fs::path root;

    fs::path workspace() const { return root / "data" / "traces.sqlite"; }
    fs::path cache() const { return root / "cache"; }
};

void test_workspace(const fs::path &directory)
{
    const Place place(directory);
    Workspace first(place.workspace()), second(place.workspace());
    check(first.attachments("a").empty() && first.labels("k").empty() &&
              !fs::exists(place.workspace()),
          "reading makes no file");
    first.set_labels("k", {"Name", "Notes\nof two lines", {"x", "y", "x"}});
    first.set_attachments("a", {{"/one", "k", true, "{}", "{}"}, {"/two", "", false, "c", "s"}});
    first.set_attachments("b", {{"/three", "k", false, "{}", "{}"}});
    const Workspace::Labels labels = second.labels("k");
    check(labels.name == "Name" && labels.notes == "Notes\nof two lines" &&
              labels.tags == std::vector<std::string>{"x", "y", "x"},
          "labels are there for others");
    const std::vector<Workspace::Attachment> found = second.attachments("a");
    check(found.size() == 2 && found[0].path == "/one" && found[0].key == "k" &&
              found[0].is_active && found[1].path == "/two" && found[1].choice == "c" &&
              found[1].scope == "s" && !found[1].is_active,
          "attachments keep their order");
    using Bookmarks = Workspace::Bookmarks;
    first.change_bookmarks("k", [](Bookmarks &marks)
                           { marks = {{9, {"n", "o", "#000001", "g"}}, {4, {}}}; });
    check(!message_of<std::runtime_error>(
               [&]
               {
                   second.change_bookmarks("k",
                                           [](Bookmarks &marks)
                                           {
                                               marks.clear();
                                               throw std::runtime_error("no");
                                           });
               })
               .empty(),
          "a change that fails");
    const Bookmarks marks = second.bookmarks("k");
    check(marks.size() == 2 && marks.count(4) && marks.at(9).name == "n" &&
              marks.at(9).note == "o" && marks.at(9).color == "#000001" &&
              marks.at(9).group == "g" && second.bookmarks("x").empty(),
          "bookmarks are there for others");
    second.set_attachments("a", {});
    second.set_labels("k", {});
    check(first.bookmarks("k").size() == 2, "bookmarks need no labels");
    {
        // As the first version was.
        Database database(place.workspace(), Database::Access::write);
        database.run("DROP TABLE bookmark");
        database.run("PRAGMA user_version = 1");
    }
    check(second.bookmarks("k").empty() && second.attachments("b").size() == 1,
          "an older workspace keeps what it has");
    check(first.attachments("a").empty() && first.attachments("b").size() == 1 &&
              first.labels("k").empty(),
          "attachments of another database stay");

    {
        Database database(place.workspace(), Database::Access::write);
        database.run("PRAGMA user_version = 1000");
    }
    check(!message_of<StorageError>([&] { first.attachments("a"); }).empty() &&
              !message_of<StorageError>([&] { first.set_attachments("a", {}); }).empty(),
          "a newer workspace is left alone");
    std::ofstream(place.root / "text") << "This is not a database, and nobody may replace it.";
    Workspace damaged(place.root / "text");
    check(!message_of<StorageError>([&] { damaged.set_labels("k", {"n", "", {}}); }).empty(),
          "another file is left alone");
    {
        Database database(place.root / "other", Database::Access::write);
        database.run("CREATE TABLE something(x)");
    }
    Workspace foreign(place.root / "other");
    check(!message_of<StorageError>([&] { foreign.set_labels("k", {"n", "", {}}); }).empty(),
          "another database is left alone");
}

// ---- Sessions ----

// The program that several processes of `programs.rxt` ran.
class Program : public DatabaseReader
{
  public:
    DatabaseImage image;
    std::map<uint64_t, uint8_t> memory;
    std::map<uint64_t, bool> fixed;
    // Offsets of their areas, with the start as the first one.
    std::vector<std::vector<AddressRange>> areas;

    std::vector<DatabaseFunction> functions() override
    {
        std::vector<DatabaseFunction> result;
        for (const std::vector<AddressRange> &ranges : areas)
        {
            DatabaseFunction &function = result.emplace_back();
            function.address = image.base + ranges.front().first;
            for (const AddressRange &range : ranges)
                function.areas.push_back({image.base + range.first, image.base + range.last});
        }
        return result;
    }
    explicit Program(uint64_t base)
    {
        image.format = rxt::ImageFormat::elf;
        image.name = "first";
        image.digest.emplace().fill(0x11);
        image.isas = {rxt::Isa::x86_64};
        image.base = base;
        image.size = 0x4000;
        const std::vector<uint8_t> code = {0x90, 0x0f, 0x05, 0x90, 0x0f, 0x0b, 0x8a, 0x00};
        for (size_t at = 0; at < code.size(); ++at)
            memory[0x1000 + at] = code[at];
    }
    DatabaseCode read(uint64_t address, size_t size) override
    {
        DatabaseCode code;
        for (size_t at = 0; at < size; ++at)
        {
            const uint64_t offset = address + at - image.base;
            const auto found = memory.find(offset);
            code.bytes.push_back(found == memory.end() ? 0 : found->second);
            code.is_known.push_back(found != memory.end());
            code.is_fixed.push_back(fixed.count(offset) != 0);
        }
        return code;
    }
};

// Somebody who works with a database.
struct Desk
{
    Program program;
    Session session;

    Desk(const Place &place, const std::string &database, uint64_t base = 0x10000)
        : program(base),
          session(database, program.image, Session::Places{place.cache(), place.workspace()})
    {
    }
    Value ask(const std::string &name, uint64_t recording = 0, const std::string &options = "",
              const std::string &path = "")
    {
        Progress progress;
        return parse_json(answer(session, program, {name, recording, path, options},
                                 [&](const std::function<void(Progress *)> &work)
                                 { work(&progress); }));
    }
    // The number of the recording.
    uint64_t attach(const fs::path &path, const std::string &options = "")
    {
        const Value answer = ask("import", 0, options, path.u8string());
        const Value *number = answer.find("recording");
        check(number != nullptr, "a file can be attached: " + answer.json());
        return number ? *number->get_number() : 0;
    }
    Value wait(uint64_t recording = 0) { return ask("status", recording, "{\"wait\":60000}"); }
};

// Members by their names, one below the other.
std::string get(const Value &value, std::initializer_list<const char *> names)
{
    const Value *at = &value;
    for (const char *name : names)
        if (at)
            at = at->find(name);
    return at ? at->json() : "nothing";
}

std::string error_of(const Value &answer) { return get(answer, {"error", "code"}); }

// The members of all rows, separated by spaces.
std::string rows(const Value &answer, const std::vector<const char *> &names)
{
    std::string text;
    const Value *list = answer.find("rows");
    if (!list)
        return answer.json();
    for (const Value &row : *list->items())
    {
        text += text.empty() ? "" : ", ";
        for (const char *name : names)
            text += (name == names.front() ? "" : " ") + row.find(name)->plain();
    }
    return text;
}

void test_answers(const std::string &folder, const Place &place)
{
    Desk desk(place, "/a.i64");
    check_text(get(desk.ask("list"), {"rows"}), "[]", "a new database has no recordings");
    check_text(error_of(desk.ask("events")), "\"no-recording\"", "events of nothing");
    check_text(error_of(desk.ask("status", 1)), "\"no-recording\"", "status of nothing");
    check_text(error_of(desk.ask("nonsense")), "\"invalid\"", "an unknown question");
    check_text(error_of(desk.ask("import")), "\"invalid\"", "a missing path");
    check_text(error_of(desk.ask("list", 0, "{\"x\":1}")), "\"invalid\"", "an unknown option");
    check_text(error_of(desk.ask("list", 0, "{")), "\"invalid\"", "damaged options");

    const uint64_t number = desk.attach(folder + "/programs.rxt");
    const Value status = desk.wait(number);
    check_text(get(status, {"status"}), "\"ready\"", "the recording is loaded: " + status.json());
    check_text(get(status, {"file"}), "\"present\"", "its file is there");
    check_text(get(status, {"active"}), "true", "the first recording is the active one");
    check_text(get(status, {"details", "mode"}), "\"user\"", "its mode");
    check_text(get(status, {"details", "windows"}), "1", "its windows");
    check_text(get(status, {"labels"}), R"({"name":"programs","tags":[],"notes":""})",
               "its name is that of the file");
    check_text(get(status, {"progress"}), "null", "nothing goes on");
    check_text(get(status, {"warnings"}), "[]", "nothing is wrong");

    // Two processes ran the program, so that somebody has to choose.
    check_text(get(status, {"mapping"}), "\"ambiguous\"", "two processes");
    check_text(error_of(desk.ask("events", 0, R"({"address":"0x11001"})")), "\"ambiguous\"",
               "an address of the database is ambiguous");
    check_text(error_of(desk.ask("coverage")), "\"ambiguous\"", "coverage is ambiguous");
    check_text(rows(desk.ask("events", 0, R"({"recorded_address":"0x401000"})"),
                    {"event", "database_address", "code"}),
               "23 - -", "recorded addresses need no choice");
    check_text(error_of(desk.ask("select", 0, R"({"spaces":[1]})")), "\"invalid\"",
               "an address space without the program");
    check_text(error_of(desk.ask("select", 0, R"({"spaces":[7]})")), "\"invalid\"",
               "an address space that does not exist");
    check_text(get(desk.ask("status"), {"mapping"}), "\"ambiguous\"", "a mistake changes nothing");

    Value chosen = desk.ask("select", 0, R"({"spaces":[2]})");
    check_text(get(chosen, {"mapping"}), "\"verified\"", "one process was chosen");
    check_text(get(chosen, {"choice"}), R"({"spaces":[2]})", "the choice");
    check_text(rows(desk.ask("events", 0, R"({"address":["0x11003","0x11004:0x11008"]})"),
                    {"event", "process", "address", "database_address", "code"}),
               "13 102 0x558123401003 0x11003 same, 15 102 0x558123401004 0x11004 same",
               "events of the program in one process");
    check_text(rows(desk.ask("events", 0, R"({"program":true,"before":15,"limit":1})"), {"event"}),
               "13", "events before another one");
    const char *const calls = R"({"type":["call","return","jump"]})";
    check_text(rows(desk.ask("events", 0, calls), {"event", "target", "database_target"}),
               "3 0x558123401001 -, 8 0x558123401001 -", "calls in the other process");
    check_text(error_of(desk.ask("events", 0, R"({"address":"0x20000"})")), "\"unmapped\"",
               "an address that the program does not have");
    check_text(get(desk.ask("events", 0, R"({"address":"0x11001","count":true})"), {"count"}), "0",
               "the program has the address, but it did not run in this process");

    chosen = desk.ask("select", 0, R"({"all_spaces":true})");
    check_text(get(chosen, {"mapping"}), "\"verified\"", "all processes were chosen");
    check_text(rows(desk.ask("events", 0, calls), {"event", "target", "database_target"}),
               "3 0x558123401001 0x11001, 8 0x558123401001 0x11001",
               "where the database shows the targets of calls");
    check_text(rows(desk.ask("coverage"),
                    {"address", "size", "executions", "versions", "matching", "code"}),
               "0x11000 1 1 1 1 same, 0x11001 2 8 1 8 same, 0x11003 1 6 1 6 same, "
               "0x11004 2 1 1 1 same, 0x11006 2 2 1 2 same",
               "coverage of the program");
    check_text(rows(desk.ask("coverage", 0, R"({"ranges":true})"),
                    {"begin", "end", "instructions", "executions"}),
               "0x11000 0x11008 5 18", "ranges of the program");
    const Value page = desk.ask("coverage", 0, R"({"limit":2,"from":"0x11001"})");
    check_text(rows(page, {"address"}), "0x11001, 0x11003", "a part of the coverage");
    check_text(get(page, {"next"}), "\"0x11004\"", "where it goes on");

    // The database can show something else than what ran.
    desk.program.memory[0x1003] = 0xcc;
    desk.program.memory[0x1005] = 0xcc;
    desk.program.fixed[0x1005] = true;
    desk.program.memory.erase(0x1007);
    check_text(rows(desk.ask("coverage"), {"address", "matching", "code"}),
               "0x11000 1 same, 0x11001 8 same, 0x11003 0 different, 0x11004 1 relocated, "
               "0x11006 0 unknown",
               "coverage of changed code");
    check_text(get(desk.ask("coverage", 0, R"({"count":true})"), {"coverage"}),
               R"({"addresses":5,"executions":18,"retired":16,"matching":10,)"
               R"("code":{"same":2,"relocated":1,"different":1,"unknown":1}})",
               "how much code is the same");
    check_text(rows(desk.ask("events", 0, R"({"events":"12:16"})"),
                    {"event", "bytes", "code", "database_bytes"}),
               "12 0f05 same -, 13 90 different cc, 14 90 - -, 15 0f0b relocated 0fcc",
               "events with changed code");

    // Addresses of the recording give the same as the command line.
    const auto file = MappedFile::open(folder + "/programs.rxt");
    const Store store(file, file->bytes());
    Filter filter;
    check_text(get(desk.ask("coverage", 0, R"({"recorded":true})"), {"rows"}),
               get(describe_coverage(store, filter, {}).value(), {"rows"}),
               "coverage of the recording");
    filter.images = {2};
    CoverageView view;
    view.shows_first = true;
    check_text(get(desk.ask("coverage", 0, R"({"module":2,"first":true})"), {"rows"}),
               get(describe_coverage(store, filter, view).value(), {"rows"}),
               "coverage of a module");
    check_text(rows(desk.ask("coverage", 0, R"({"first":true})"),
                    {"address", "executions", "retired", "first"}),
               "0x11000 1 1 0, 0x11001 8 8 1, 0x11003 6 6 5, 0x11004 1 0 15, 0x11006 2 1 17",
               "attempts and the first event");
    check_text(rows(desk.ask("coverage", 0, R"({"first":true,"ranges":true,"events":"8:"})"),
                    {"begin", "executions", "retired", "first"}),
               "0x11001 13 11 9", "attempts and the first event of a range");
    check_text(get(desk.ask("modules"), {"rows"}), get(describe_modules(store).value(), {"rows"}),
               "modules");
    check_text(get(desk.ask("contexts"), {"rows"}),
               get(describe_contexts(store, summarize(store)).value(), {"rows"}), "contexts");
    check_text(get(desk.ask("contexts"), {"spaces"}), get(describe_spaces(store).value(), {"rows"}),
               "address spaces");
    check_text(get(desk.ask("windows"), {"rows"}),
               get(describe_windows(summarize(store)).value(), {"rows"}), "windows");
    check_text(error_of(desk.ask("events", 0, R"({"module":9})")), "\"invalid\"",
               "a module that does not exist");
    check_text(error_of(desk.ask("events", 0, R"({"changes":"x0"})")), "\"invalid\"",
               "a register that does not exist");
    check_text(error_of(desk.ask("events", 0, R"({"changes":"rax"})")), "\"unavailable\"",
               "a register that was not recorded");
    check_text(error_of(desk.ask("events", 0, R"({"reads":"0x10"})")), "\"unavailable\"",
               "accesses that were not recorded");
    check_text(error_of(desk.ask("events", 0, R"({"address":1,"module":0})")), "\"invalid\"",
               "two kinds of addresses");
    check_text(error_of(desk.ask("events", 0, R"({"limit":1000001})")), "\"invalid\"",
               "too many rows");

    // Types, processes and the ends of calls
    check_text(rows(desk.ask("events", 0, R"({"type":["return","thread-ended"]})"),
                    {"event", "flow", "target"}),
               "3 return 0x558123401001, 8 return 0x558123401001, 23 sequential -",
               "events of some types");
    check_text(rows(desk.ask("events", 0, R"({"type":"system","program":true,"limit":2})"),
                    {"event", "database_address"}),
               "1 0x11001, 4 0x11001", "events of a type in the program");
    check_text(rows(desk.ask("events", 0, R"({"process":102})"), {"event"}), "13, 14, 15",
               "events of a process");
    check_text(rows(desk.ask("events", 0, R"({"program":true,"process":[102]})"), {"event"}),
               "13, 15", "events of the program in a process");
    check_text(error_of(desk.ask("events", 0, R"({"process":9})")), "\"invalid\"",
               "a process that does not exist");
    check_text(error_of(desk.ask("events", 0, R"({"type":"ret"})")), "\"invalid\"",
               "a type that does not exist");
    check_text(error_of(desk.ask("events", 0, R"({"type":"cpu-reset"})")), "\"unavailable\"",
               "a type that was not recorded");
    const Value call = desk.ask("events", 0, R"({"call_of":3})");
    check_text(rows(call, {"event"}) + get(call, {"certain"}) + get(call, {"reason"}),
               "null\"the recording does not have the call\"", "a call that was not recorded");
    check_text(error_of(desk.ask("events", 0, R"({"return_of":3})")), "\"invalid\"",
               "the end of something that is no call");
    check_text(error_of(desk.ask("events", 0, R"({"return_of":3,"lane":0})")), "\"invalid\"",
               "the end of a call with a filter");

    // The scope is the part that is looked at.
    chosen = desk.ask("select", 0, R"({"context":102,"events":"0:15"})");
    check_text(get(chosen, {"scope"}), R"({"context":102,"events":"0:15"})", "the scope");
    check_text(get(chosen, {"choice"}), R"({"all_spaces":true})", "the choice stays");
    check_text(rows(desk.ask("events"), {"event"}), "13, 14", "events in the scope");
    check_text(rows(desk.ask("events", 0, R"({"context":101})"), {"event"}), "11",
               "a question can have another scope");
    check_text(get(desk.ask("events", 0, R"({"everything":true,"count":true})"), {"count"}), "25",
               "a question can be about everything");
    check_text(error_of(desk.ask("select", 0, R"({"lane":5})")), "\"invalid\"",
               "a lane that does not exist");
    chosen = desk.ask("select", 0, R"({"everything":true,"automatic":true})");
    check_text(get(chosen, {"scope"}) + get(chosen, {"choice"}) + get(chosen, {"mapping"}),
               "{}{}\"ambiguous\"", "back to the beginning");

    // Another module can be taken for the program.
    chosen = desk.ask("select", 0, R"({"modules":2})");
    check_text(get(chosen, {"mapping"}), "\"manual\"", "a library was chosen");
    check_text(rows(desk.ask("events", 0, R"({"program":true})"), {"event", "database_address"}),
               "7 0x10500, 8 0x10501", "events of the library");

    check_text(
        get(desk.ask("describe", 0, R"({"name":"Baseline","tags":["good","fast"],"notes":"a\nb"})"),
            {"labels"}),
        R"({"name":"Baseline","tags":["good","fast"],"notes":"a\u000ab"})", "labels");
    check_text(get(desk.ask("describe", 0, R"({"tags":[]})"), {"labels"}),
               R"({"name":"Baseline","tags":[],"notes":"a\u000ab"})", "other labels stay");

    // Three attachments, of which one cannot be read.
    const uint64_t second = desk.attach(folder + "/machine.rxt");
    std::ofstream(place.root / "text.rxt") << "This is not a recording.";
    const uint64_t third = desk.attach(place.root / "text.rxt");
    desk.wait(second);
    const Value failed = desk.wait(third);
    check_text(get(failed, {"status"}), "\"failed\"", "a file that is not a recording");
    check(get(failed, {"failure"}).size() > 6, "why it failed");
    check_text(error_of(desk.ask("events", third)), "\"failed\"", "events of a failure");
    check_text(rows(desk.ask("list"), {"recording", "name", "mode", "architecture", "instructions",
                                       "status", "mapping", "active"}),
               "1 Baseline user x86-64 25 ready manual yes, "
               "2 machine system aarch64 15 ready unmapped no, "
               "3 text - - - failed - no",
               "the list");
    check_text(error_of(desk.ask("select", third, R"({"base":0})")), "\"failed\"",
               "a choice for a failure");
    check_text(get(desk.ask("select", second), {"active"}), "true", "another active recording");
    check_text(get(desk.ask("detach", second), {"recording"}), "2", "detaching");
    check_text(rows(desk.ask("list"), {"recording", "active"}), "1 yes, 3 no",
               "the rest is still there");
    check(fs::exists(folder + "/machine.rxt"), "the file of a detached recording stays");

    // Somebody who shows recordings only has to compare one number.
    std::string before = get(desk.ask("list"), {"revision"});
    for (const char *name : {"list", "status", "events", "coverage", "bookmarks", "modules"})
        desk.ask(name);
    check_text(get(desk.ask("list"), {"revision"}), before, "questions change nothing");
    const std::vector<std::pair<const char *, const char *>> changes = {
        {"select", R"({"context":2})"},         {"select", R"({"everything":true})"},
        {"select", R"({"spaces":[0]})"},        {"select", ""},
        {"describe", R"({"notes":"changed"})"}, {"bookmarks", R"({"set":3,"name":"x"})"},
        {"bookmarks", R"({"remove":3})"},       {"detach", ""},
    };
    for (const auto &[name, options] : changes)
    {
        const Value answer = desk.ask(name, 1, options);
        check(!answer.find("error"), std::string(name) + " " + options + ": " + answer.json());
        const std::string after = get(desk.ask("list"), {"revision"});
        check(after != before, std::string("a change by ") + name + " " + options);
        before = after;
    }
}

// A process that loads the program at 0x558123400000 before event 1 and removes
// it before event 3. The other instructions are in it.
void write_states(const fs::path &path)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    rxt::Config config;
    using rxt::Capability;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::registers, Capability::reads,
          Capability::writes, Capability::external_writes, Capability::external_registers,
          Capability::modules, Capability::mappings, Capability::transitions})
        config.capabilities |= uint64_t(capability);
    config.chunk_instructions = 2;
    config.architecture.add("rax", rxt::RegisterClass::scalar, 64);
    config.architecture.add("rflags", rxt::RegisterClass::flags, 32);
    config.architecture.add("xmm0", rxt::RegisterClass::vector, 128);
    rxt::RecordingWriter file(
        [&](Bytes bytes)
        { out.write(reinterpret_cast<const char *>(bytes.data), std::streamsize(bytes.size)); },
        config);
    file.add_lane();
    rxt::LaneWriter lane(file, "", 1);
    const uint64_t base = 0x558123400000;
    const uint8_t nop[] = {0x90};
    Output process;
    process.varint(102);
    process.varint(1);
    lane.system_event(rxt::system_code::process, std::move(process));
    lane.change(0, 1);
    lane.instruction(lane.site(0x401000, 0, {nop, 1}));

    Output module;
    for (const uint64_t field : {uint64_t(0), base, uint64_t(0x4000), uint64_t(0), uint64_t(1),
                                 uint64_t(rxt::ImageFormat::elf)})
        module.varint(field);
    module.data({});
    const std::vector<uint8_t> digest(32, 0x11);
    module.data({digest.data(), digest.size()});
    module.text("/bin/first");
    lane.system_event(rxt::system_code::loaded, std::move(module));
    Output mapping;
    for (const uint64_t field :
         {base + 0x2000, uint64_t(0x1000), uint64_t(rxt::access::read | rxt::access::write),
          uint64_t(1), uint64_t(0x1800)})
        mapping.varint(field);
    mapping.text("/bin/first");
    lane.system_event(rxt::system_code::mapped, std::move(mapping));
    const uint8_t loaded[] = {1, 2, 3, 4};
    lane.memory(base + 0x2000, {loaded, 4});
    lane.change(0, 0x1234);
    lane.change(2, 7);
    lane.access(true, base + 0x2002, 2, 0x0605);
    lane.instruction(lane.site(base + 0x1000, 0, {nop, 1}));
    lane.change(0, base + 0x2004);
    lane.change(1, 0x3041);
    // Points to that instruction.
    const uint8_t pointer[] = {0x01, 0x10, 0x40, 0x23, 0x81, 0x55, 0, 0};
    lane.memory(base + 0x2018, {pointer, 8});
    lane.instruction(lane.site(base + 0x1001, 0, {nop, 1}));

    Output unloaded;
    unloaded.varint(0);
    lane.system_event(rxt::system_code::unloaded, std::move(unloaded));
    lane.instruction(lane.site(0x401000, 0, {nop, 1}));
    lane.finish(rxt::EndReason::completed, "");
    file.finish();
}

void test_states(const std::string &folder, const Place &place)
{
    write_states(place.root / "states.rxt");
    Desk desk(place, "/states.i64");
    desk.attach(place.root / "states.rxt");
    check_text(get(desk.wait(), {"mapping"}), "\"verified\"", "the program is known");

    const Value registers = desk.ask("registers", 0, R"({"event":1})");
    check_text(rows(registers, {"register", "before", "after", "set"}),
               "rax 0x1 0x1234 yes, rflags - - no, "
               "xmm0 - 0x????????????????0000000000000007 yes",
               "registers at an event");
    check_text(get(registers, {"mapping"}) + get(registers, {"context"}) +
                   get(registers, {"certain"}),
               "\"verified\"1true", "what is known about all of them");
    const Value parts = desk.ask("registers", 0, R"({"event":2,"parts":true})");
    check_text(rows(parts, {"register", "database_before", "database_after", "usual"}),
               "rax - 0x12004 -, rflags - - -, xmm0 - - -",
               "registers with addresses of the program");
    const std::vector<Value> &described = *parts.find("rows")->items();
    check_text(get(described[0], {"parts"}),
               R"([{"register":"eax","before":"0x1234","after":"0x23402004"},)"
               R"({"register":"ax","before":"0x1234","after":"0x2004"},)"
               R"({"register":"al","before":"0x34","after":"0x4"},)"
               R"({"register":"ah","before":"0x12","after":"0x20"}])",
               "the parts of a register");
    std::string flags;
    for (const Value &field : *described[1].find("fields")->items())
        flags += *field.find("name")->get_text() + field.find("before")->json() +
                 field.find("after")->json() + ' ';
    check_text(flags,
               "IDnull0 VIPnull0 VIFnull0 ACnull0 VMnull0 NTnull0 IOPLnull3 OFnull0 DFnull0 "
               "IFnull0 TFnull0 SFnull0 ZFnull1 AFnull0 PFnull0 CFnull1 ",
               "the flags of a register");

    const std::vector<const char *> columns = {
        "address", "database_address", "size", "bytes", "source", "from", "certain", "missing"};
    const Value before = desk.ask("memory", 0, R"({"event":1,"address":"0x12000","size":6})");
    check_text(rows(before, columns),
               "0x558123402000 0x12000 4 01020304 change 1 yes -, "
               "0x558123402004 0x12004 2 - - - - unseen",
               "memory of the program before an event");
    check_text(get(before, {"memory"}) + get(before, {"moment"}) + get(before, {"mapping"}),
               "nothing\"before\"\"verified\"", "what was asked");
    check_text(get(before, {"mapped"}),
               R"({"address":"0x558123402000","size":"0x1000","access":"rw-","shared":false,)"
               R"("offset":"0x1800","name":"/bin/first","from":1,"until":null})",
               "what is mapped there");
    const std::vector<const char *> used = {"event",   "kind", "instruction", "database_address",
                                            "address", "size", "bytes"};
    const Value uses =
        desk.ask("memory", 0, R"({"event":1,"address":"0x12000","size":6,"uses":"all"})");
    check_text(rows(uses, used) + " " + get(uses, {"complete"}) + get(uses, {"next"}),
               "1 change - - 0x558123402000 4 01020304, "
               "1 write 0x558123401000 0x11000 0x558123402002 2 0506 truenull",
               "what used the memory of the program");
    const Value last = desk.ask(
        "memory", 0,
        R"({"event":3,"recorded_address":"0x558123402000","uses":["read","write"],"before":3})");
    check_text(rows(last, used) + " " + get(last, {"next"}),
               "1 write 0x558123401000 0x11000 0x558123402002 2 0506 null",
               "the last accesses before an event");
    check_text(get(desk.ask("memory", 0,
                            R"({"event":2,"address":"0x12000","size":39,"moment":"after",)"
                            R"("pointers":8})"),
                   {"pointers"}),
               R"([{"offset":24,"database_address":"0x11001"}])",
               "memory that points to the program");
    check_text(
        rows(desk.ask("memory", 0, R"({"event":2,"recorded_address":"0x558123402000","size":4})"),
             columns),
        "0x558123402000 0x12000 2 0102 change 1 yes -, "
        "0x558123402002 0x12002 2 0506 write 1 yes -",
        "memory by its recorded address");
    check_text(
        rows(desk.ask("memory", 0, R"({"event":1,"moment":"after","address":"0x12002","size":2})"),
             columns),
        "0x558123402002 0x12002 2 0506 write 1 yes -", "memory after an event");
    for (const char *const options :
         {R"({"event":0,"address":"0x12000"})", R"({"event":3,"address":"0x12000"})",
          R"({"event":1,"address":"0x15000"})"})
        check_text(error_of(desk.ask("memory", 0, options)), "\"unmapped\"",
                   std::string("the program is not there: ") + options);
    check_text(
        rows(desk.ask("memory", 0, R"({"event":3,"recorded_address":"0x558123402000","size":2})"),
             columns),
        "0x558123402000 - 2 0102 change 1 yes -", "memory that the program left");

    for (const char *const options :
         {R"({"address":1})", R"({"event":9,"recorded_address":1})", R"({"event":1})",
          R"({"event":1,"address":1,"recorded_address":1})",
          R"({"event":1,"recorded_address":1,"size":0})",
          R"({"event":1,"recorded_address":1,"size":1048577})",
          R"({"event":1,"recorded_address":"0xffffffffffffffff","size":2})",
          R"({"event":1,"recorded_address":1,"moment":"later"})",
          R"({"event":1,"recorded_address":1,"uses":"execute"})",
          R"({"event":1,"recorded_address":1,"uses":"all","moment":"after"})",
          R"({"event":1,"recorded_address":1,"uses":"all","from":1,"before":2})",
          R"({"event":1,"recorded_address":1,"uses":"all","pointers":8})",
          R"({"event":1,"recorded_address":1,"pointers":2})",
          R"({"event":1,"recorded_address":1,"limit":2})"})
        check_text(error_of(desk.ask("memory", 0, options)), "\"invalid\"",
                   std::string("a question about memory that makes no sense: ") + options);
    check_text(error_of(desk.ask("registers")), "\"invalid\"", "registers without an event");
    check_text(error_of(desk.ask("registers", 0, R"({"event":4})")), "\"invalid\"",
               "an event that does not exist");
    const uint64_t other = desk.attach(folder + "/contexts.rxt");
    desk.wait(other);
    check_text(error_of(desk.ask("registers", other, R"({"event":1})")), "\"unavailable\"",
               "a recording without registers");
    check_text(error_of(desk.ask("memory", other, R"({"event":1,"recorded_address":1})")),
               "\"unavailable\"", "a recording without memory");
    check_text(error_of(desk.ask("memory", 0, R"({"event":1,"physical_address":1})")),
               "\"unavailable\"", "a program without physical memory");
    check_text(
        error_of(desk.ask("memory", 0, R"({"event":1,"recorded_address":1,"physical_address":1})")),
        "\"invalid\"", "memory at two addresses");
    const uint64_t machine = desk.attach(folder + "/paged.rxt");
    desk.wait(machine);
    const std::vector<const char *> places = {"address", "physical_address", "size",
                                              "bytes",   "source",           "missing"};
    check_text(
        rows(desk.ask("memory", machine, R"({"event":300,"recorded_address":"0x13d4","size":4})"),
             places),
        "0x13d4 0x53d4 2 3781 write -, 0x13d6 0x53d6 2 - - changed",
        "memory of a machine at a virtual address");
    check_text(
        rows(desk.ask("memory", machine, R"({"event":300,"physical_address":"0x53d4","size":4})"),
             {"physical_address", "size", "bytes", "source", "missing"}),
        "0x53d4 2 3781 write -, 0x53d6 2 - - changed", "memory of a machine at a physical address");
    check_text(rows(desk.ask("memory", machine,
                             R"({"event":300,"physical_address":"0x53d4","size":4,"uses":"write",)"
                             R"("limit":1})"),
                    {"event", "kind", "instruction", "address", "physical_address", "size"}),
               "299 write 0x10c 0x13c6 0x53c6 16", "what used physical memory");
}

void test_values(const std::string &folder, const Place &place)
{
    write_states(place.root / "states.rxt");
    Desk desk(place, "/values.i64");
    desk.attach(place.root / "states.rxt");
    check_text(get(desk.wait(), {"mapping"}), "\"verified\"", "the program is known");

    const std::vector<const char *> columns = {"value", "offset",  "database_address",
                                               "count", "percent", "first"};
    const auto ask = [&](const std::string &options, uint64_t recording = 0)
    { return desk.ask("values", recording, options); };
    const Value after = ask(R"({"address":"0x11000","of":"rax:after"})");
    check_text(rows(after, columns), "0x1234 - - 1 100.000 1", "a register after an instruction");
    check_text(get(after, {"known"}) + get(after, {"distinct"}) + get(after, {"size"}) +
                   get(after, {"lowest"}) + get(after, {"first"}) + get(after, {"mapping"}),
               "118\"0x1234\"1\"verified\"", "facts about values");
    check_text(rows(ask(R"({"address":"0x11000","of":"write-address"})"), columns),
               "0x558123402002 - 0x12002 1 100.000 1", "an address in the program");
    check_text(rows(ask(R"({"address":"0x11000","of":"next"})"), columns),
               "- 0x1001 0x11001 1 100.000 1", "the next instruction");
    check_text(rows(ask(R"({"address":"0x11000","of":"write[0x12002,2]"})"), columns),
               "0x605 - - 1 100.000 1", "memory of the program that an instruction writes");
    check_text(rows(ask(R"({"recorded_address":"0x401000","of":"al"})"), columns),
               "0x4 - - 1 100.000 3", "an instruction outside of the program");
    check_text(rows(ask(R"({"recorded_address":"0x558123401000","of":"next"})"), columns),
               "0x558123401001 - 0x11001 1 100.000 1", "a recorded address");
    const std::string places = R"("places":[{"recorded_address":"0x558123401000","of":"rax"},)"
                               R"({"recorded_address":"0x558123401001","of":"ah"}])";
    check_text(rows(ask("{" + places + "}"), columns), "0x1 - - 1 50.000 1, 0x12 - - 1 50.000 2",
               "several places together");
    check_text(rows(ask("{" + places + R"(,"from":1})"), columns), "0x12 - - 1 50.000 2",
               "values from a position on");
    check_text(rows(ask("{" + places + R"(,"events":"2:"})"), columns), "0x12 - - 1 100.000 2",
               "values of some events");
    const std::vector<const char *> history = {"event", "place", "state", "value",
                                               "database_address"};
    check_text(rows(ask("{" + places + R"(,"history":true})"), history),
               "1 0 known 0x1 -, 2 1 known 0x12 -", "values in their order");
    check_text(rows(ask("{" + places + R"(,"history":true,"before":2,"limit":1})"), history),
               "1 0 known 0x1 -", "values before an event");
    check_text(
        rows(ask(R"({"recorded_address":"0x558123401001","of":"write","history":true})"), history),
        "2 0 absent - -", "an instruction that writes nothing");
    const Value other_code = ask(R"({"address":"0x11001","of":"rax"})");
    check_text(rows(other_code, columns) + get(other_code, {"known"}) +
                   get(other_code, {"different"}) + get(other_code, {"lowest"}),
               "01null", "values of code that is not in the database");

    desk.ask("select", 0, R"({"base":"0x558123400000"})");
    check_text(rows(ask(R"({"address":"0x11000","of":"next"})"), columns),
               "0x558123401001 - 0x11001 1 100.000 1", "the next instruction with a chosen base");
    check_text(rows(ask(R"({"address":"0x11000","of":"write[0x12002,1]"})"), columns),
               "0x5 - - 1 100.000 1", "memory of the program with a chosen base");
    desk.ask("select", 0, R"({"automatic":true})");

    for (const char *const options :
         {"", R"({"of":"rax"})", R"({"address":"0x11000"})", R"({"address":"0x11000","of":"foo"})",
          R"({"address":"0x11000","recorded_address":1,"of":"rax"})",
          R"({"address":"0x11000","of":"rax","before":2})",
          R"({"address":"0x11000","of":"rax","history":true,"from":1,"before":2})",
          R"({"address":"0x11000","of":"rax","module":0})",
          R"({"address":"0x11000","places":[{"address":"0x11000","of":"rax"}]})",
          R"({"places":[{"address":"0x11000","of":"rax","other":1}]})",
          R"({"places":[{"address":"0x11000","of":"rax"},{"recorded_address":1,"of":"rax"}]})"})
        check_text(error_of(ask(options)), "\"invalid\"",
                   std::string("a question about values that makes no sense: ") + options);
    check_text(error_of(ask(R"({"address":"0x11000","of":"rbx"})")), "\"unavailable\"",
               "a register that is not recorded");
    check_text(error_of(ask(R"({"address":"0x90000","of":"rax"})")), "\"unmapped\"",
               "an address outside of the program");
    const uint64_t other = desk.attach(folder + "/contexts.rxt");
    desk.wait(other);
    check_text(error_of(ask(R"({"recorded_address":1,"of":"read"})", other)), "\"unavailable\"",
               "values of a recording without memory");
}

// A trace with one-byte instructions at these offsets from 0x401000.
void write_offsets(const fs::path &path, const std::string &offsets)
{
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    for (const char offset : offsets)
        file << "INS 0x000000000040100" << offset << "  x86_64   90\n";
}

void write_trace(const fs::path &path, size_t lines)
{
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    for (size_t line = 0; line < lines; ++line)
        file << "INS 0x0000000000401" << char('0' + line % 10) << "00  x86_64   90\n";
}

void test_bookmarks(const std::string &folder, const Place &place)
{
    const auto show = [](const Value &answer)
    {
        return rows(answer,
                    {"event", "address", "database_address", "name", "note", "color", "group"}) +
               " / " + get(answer, {"changed"}) + get(answer, {"kept"});
    };
    Desk desk(place, "/marks.i64");
    const uint64_t number = desk.attach(folder + "/programs.rxt");
    desk.wait(number);
    desk.ask("select", number, R"({"spaces":[2]})");
    const auto ask = [&](const std::string &options)
    { return desk.ask("bookmarks", number, options); };
    check_text(show(ask("")), " / 00", "no bookmarks");
    check_text(show(ask(R"({"set":13,"name":"Call","color":"#80C0ff","group":"io"})")),
               "13 0x558123401003 0x11003 Call  #80c0ff io / 10", "the first bookmark");
    check_text(show(ask(R"({"set":[23,13],"note":"a\nb"})")),
               "13 0x558123401003 0x11003 Call a\\x0ab #80c0ff io, 23 0x401000 -  a\\x0ab -  / 20",
               "a note for two events");
    check_text(ask("").find("rows")->items()->front().json(),
               R"({"event":13,"lane":1,"context":102,"address":"0x558123401003","module":4,)"
               R"("offset":"0x1003","database_address":"0x11003","name":"Call","note":"a\u000ab",)"
               R"("color":"#80c0ff","group":"io"})",
               "all members of a bookmark");
    check_text(show(ask(R"({"set":13,"name":"","color":""})")),
               "13 0x558123401003 0x11003  a\\x0ab - io, 23 0x401000 -  a\\x0ab -  / 10",
               "texts can be taken away");
    check_text(get(ask(R"({"set":13,"group":"io"})"), {"changed"}), "0", "nothing new");

    // Another session of the same recording has them, too.
    Desk other(place, "/other.i64");
    other.wait(other.attach(folder + "/programs.rxt"));
    check_text(rows(other.ask("bookmarks"), {"event", "group"}), "13 io, 23 ",
               "bookmarks belong to the recording");
    other.ask("bookmarks", 0, R"({"set":2,"name":"Early"})");
    check_text(rows(ask(""), {"event"}), "2, 13, 23", "changes of another session");

    const std::string exported = get(ask(R"({"export":true})"), {"export"});
    check_text(exported,
               R"({"format":"chernobog-bookmarks","version":1,"key":)" +
                   get(desk.ask("status"), {"key"}) +
                   R"(,"instructions":25,"bookmarks":[)"
                   R"({"event":2,"address":"0x7f0000000500","name":"Early","note":"",)"
                   R"("color":null,"group":""},)"
                   R"({"event":13,"address":"0x558123401003","name":"","note":"a\u000ab",)"
                   R"("color":null,"group":"io"},)"
                   R"({"event":23,"address":"0x401000","name":"","note":"a\u000ab",)"
                   R"("color":null,"group":""}]})",
               "exported bookmarks");
    check_text(rows(ask(R"({"remove_group":"io"})"), {"event"}), "2, 23", "without a group");
    check_text(rows(ask(R"({"remove":[2,5]})"), {"event"}), "23", "without an event");
    ask(R"({"set":23,"name":"Mine"})");
    check_text(rows(ask(R"({"import":)" + exported + "}"), {"event", "name"}) + " / " +
                   get(ask(R"({"import":)" + exported + "}"), {"kept"}),
               "2 Early, 13 , 23 Mine / 1", "imported bookmarks replace nothing");
    check_text(rows(ask(R"({"replace":true,"import":)" + exported + "}"), {"event", "name"}),
               "2 Early, 13 , 23 ", "imported bookmarks replace others");
    check_text(get(ask(R"({"export":true})"), {"export"}), exported, "the same as before");

    const auto refused = [&](const std::string &options)
    { check_text(error_of(ask(options)), "\"invalid\"", "bookmarks that do not fit: " + options); };
    for (const char *options :
         {R"({"set":25})", R"({"set":1,"remove":1})", R"({"name":"x"})", R"({"replace":true})",
          R"({"set":1,"color":"red"})", R"({"set":1,"color":"#12345g"})", R"({"import":{}})",
          R"({"import":[]})", R"({"import":{"format":"chernobog-bookmarks","version":2}})"})
        refused(options);
    const auto changed = [&](const std::string &from, const std::string &to)
    {
        std::string text = exported;
        text.replace(text.find(from), from.size(), to);
        return R"({"import":)" + text + "}";
    };
    refused(changed("\"event\":13", "\"event\":14"));
    refused(changed("\"event\":13", "\"event\":99"));
    refused(changed("\"event\":13,", ""));
    refused(changed("\"note\":", "\"notes\":"));
    refused(changed("\"key\":\"", "\"key\":\"0"));
    check_text(rows(ask(""), {"event"}), "2, 13, 23", "mistakes change nothing");

    // Those of a temporary recording are gone with it.
    const uint64_t temporary = desk.attach(folder + "/machine.rxt", R"({"temporary":true})");
    desk.wait(temporary);
    desk.ask("bookmarks", temporary, R"({"set":3,"name":"Here"})");
    check_text(rows(desk.ask("bookmarks", temporary), {"event", "name"}), "3 Here",
               "a bookmark of a temporary recording");
    desk.ask("detach", temporary);
    const uint64_t again = desk.attach(folder + "/machine.rxt");
    desk.wait(again);
    check_text(rows(desk.ask("bookmarks", again), {"event"}), "", "it was not stored");
}

// Questions about several recordings of the same program.
void test_several(const std::string &folder, const Place &place)
{
    Desk desk(place, "/several.i64");
    const auto attach = [&](const char *name, const std::string &offsets)
    {
        const fs::path path = place.root / name;
        write_offsets(path, offsets);
        const uint64_t number = desk.attach(path);
        desk.wait(number);
        desk.ask("select", number, R"({"base":"0x400000"})");
        return number;
    };
    check(attach("a.txt", "01232") == 1 && attach("b.txt", "0245") == 2 &&
              attach("c.txt", "0026") == 3,
          "three recordings");
    desk.wait(desk.attach(folder + "/machine.rxt"));
    const auto coverage = [&](const std::string &options, uint64_t recording = 0)
    {
        return rows(desk.ask("coverage", recording, options),
                    {"address", "executions", "recordings"});
    };
    check_text(coverage(R"({"recordings":[1,2]})"),
               "0x11000 2 2, 0x11001 1 1, 0x11002 3 2, 0x11003 1 1, 0x11004 1 1, 0x11005 1 1",
               "coverage of two recordings");
    check_text(coverage(R"({"recordings":[1,2,3],"shared":true})"), "0x11000 4 3, 0x11002 4 3",
               "addresses that all have");
    check_text(coverage(R"({"recordings":[1,2],"without":3})"),
               "0x11001 1 1, 0x11003 1 1, 0x11004 1 1, 0x11005 1 1",
               "addresses that another one does not have");
    check_text(coverage(R"({"recordings":[1,2],"shared":true,"without":3})"), "",
               "nothing is left");
    check_text(coverage(R"({"without":[2,3]})", 1), "0x11001 1 1, 0x11003 1 1",
               "one recording without others");
    check_text(coverage(R"({"recordings":[2,1,2],"address":"0x11002:0x11004"})"),
               "0x11002 3 2, 0x11003 1 1", "some addresses of two recordings");

    const Value all =
        desk.ask("coverage", 0, R"({"all_recordings":true,"without":3,"count":true})");
    // The database has another instruction at three of the addresses.
    check_text(get(all, {"coverage"}),
               R"({"addresses":4,"executions":4,"retired":null,"matching":1,)"
               R"("code":{"same":1,"relocated":0,"different":3,"unknown":0}})",
               "counts of two recordings");
    std::string parts;
    for (const Value &part : *all.find("recordings")->items())
        for (const char *name :
             {"recording", "name", "mapping", "without", "addresses", "executions"})
            parts += part.find(name)->plain() + ' ';
    check_text(parts, "1 a manual no 4 5 2 b manual no 4 4 3 c manual yes 3 4 ",
               "what each recording has");
    const std::string reason =
        R"("code":"unmapped","message":"recording 4: the recording is of another processor"})";
    check_text(get(all, {"unusable"}), "[{\"recording\":4," + reason + "]",
               "recordings that cannot be used");
    check_text(rows(desk.ask("coverage", 1, R"({"first":true,"without":2})"),
                    {"address", "first", "retired"}),
               "0x11001 1 -, 0x11003 3 -", "first events that other recordings do not have");

    // The scope of each recording applies.
    desk.ask("select", 1, R"({"events":"0:2"})");
    check_text(coverage(R"({"recordings":[1,3]})"),
               "0x11000 3 2, 0x11001 1 1, 0x11002 1 1, "
               "0x11006 1 1",
               "a part of one recording");
    check_text(coverage(R"({"recordings":[1,3],"everything":true,"shared":true})"),
               "0x11000 3 2, 0x11002 3 2", "everything of both");

    for (const char *options :
         {R"({"recordings":[1],"all_recordings":true})", R"({"recordings":[1,2],"without":2})",
          R"({"recordings":[1,2],"events":"0:3"})", R"({"recordings":[1,2],"module":0})",
          R"({"recordings":[1,2],"first":true})", R"({"recordings":[]})",
          R"({"recordings":[1,2],"recorded":true})"})
        check_text(error_of(desk.ask("coverage", 0, options)), "\"invalid\"",
                   std::string("options that do not fit: ") + options);
    check_text(error_of(desk.ask("coverage", 1, R"({"recordings":[1,2]})")), "\"invalid\"",
               "one recording and several ones");
    check_text(error_of(desk.ask("coverage", 1, R"({"shared":true})")), "\"invalid\"",
               "nothing to share");
    check_text(error_of(desk.ask("coverage", 0, R"({"recordings":[1,9]})")), "\"no-recording\"",
               "a recording that does not exist");
    check_text(get(desk.ask("coverage", 0, R"({"recordings":[1,4]})"), {"error"}), "{" + reason,
               "a recording without the program");
    for (const uint64_t number : {1, 2, 3})
        desk.ask("detach", number);
    check_text(error_of(desk.ask("coverage", 0, R"({"all_recordings":true})")), "\"no-recording\"",
               "no recording has the program");
}

// What was observed of the functions of a database.
void test_functions(const std::string &folder, const Place &place)
{
    Desk desk(place, "/functions.i64");
    desk.wait(desk.attach(folder + "/programs.rxt"));
    desk.ask("select", 1, R"({"all_spaces":true})");
    // Instructions were executed from 0x1000 to 0x1007. One function has a part
    // elsewhere, and the first one does not begin where it was entered.
    desk.program.areas = {
        {{0xff0, 0x1002}}, {{0x1003, 0x1005}, {0x1006, 0x100f}}, {{0x1100, 0x110f}}};
    const auto functions = [&](const std::string &options)
    {
        Value answer = desk.ask("coverage", 0, options);
        const std::string rest = " / " + get(answer, {"functions"}) + get(answer, {"next"});
        std::vector<const char *> names = {"address",   "size",    "covered",    "addresses",
                                           "different", "entries", "executions", "retired"};
        if (options.find("first") != std::string::npos)
            names.push_back("first");
        return rows(answer, names) + rest;
    };
    check_text(functions(R"({"functions":true,"first":true})"),
               "0x10ff0 19 3 2 0 0 9 9 0, 0x11003 13 5 3 0 6 9 7 5 / 3null",
               "functions that were observed");
    check_text(functions(R"({"functions":true,"unobserved":true,"limit":2,"from":"0x11003"})"),
               "0x11003 13 5 3 0 6 9 7, 0x11100 16 0 0 0 0 0 0 / 3null", "all functions");
    check_text(functions(R"({"functions":true,"limit":1})"),
               "0x10ff0 19 3 2 0 0 9 9 / 3\"0x11003\"", "a part of the functions");
    // The database shows something else than what ran.
    desk.program.memory[0x1003] = 0xcc;
    check_text(functions(R"({"functions":true})"),
               "0x10ff0 19 3 2 0 0 9 9, 0x11003 13 4 2 1 0 3 1 / 3null",
               "a function with other code");
    for (const char *options :
         {R"({"functions":true,"count":true})", R"({"functions":true,"ranges":true})",
          R"({"functions":true,"recorded":true})", R"({"unobserved":true})"})
        check_text(error_of(desk.ask("coverage", 1, options)), "\"invalid\"",
                   std::string("options that do not fit: ") + options);

    const fs::path path = place.root / "a.txt";
    write_offsets(path, "0033");
    desk.wait(desk.attach(path));
    desk.ask("select", 2, R"({"base":"0x400000"})");
    // The log of a program knows neither modules nor address spaces, which is not
    // the same as having none.
    const Value contexts = desk.ask("contexts", 2);
    check(contexts.find("spaces")->json() == "null" && contexts.find("rows")->items()->size() == 1,
          "threads without address spaces: " + contexts.json());
    for (const char *options : {R"({"module":0})", R"({"space":0})"})
        check_text(error_of(desk.ask("events", 2, options)), "\"unavailable\"",
                   std::string("a log cannot answer ") + options);
    desk.program.memory[0x1003] = 0x90;
    check_text(functions(R"({"functions":true,"recordings":[1,2]})"),
               "0x10ff0 19 3 2 0 0 11 -, 0x11003 13 5 3 0 8 11 - / 3null",
               "functions of two recordings");
}

// The coverage that the windows of a database show.
void test_overlay(const std::string &folder, const Place &place)
{
    Desk desk(place, "/overlay.i64");
    const Overlay &overlay = desk.session.overlay();
    const auto show = [&](const Value &answer)
    {
        const Value *problem = answer.find("problem");
        std::string text = get(answer, {"wanted"}) + ' ' + get(answer, {"shown"}) + ' ' +
                           (problem->json() == "null" ? "-" : problem->find("code")->plain());
        if (answer.find("coverage")->json() != "null")
            text += ' ' + get(answer, {"coverage", "addresses"}) + ' ' +
                    get(answer, {"coverage", "executions"});
        return text;
    };
    const auto scale = [](const Value &answer)
    {
        std::string text;
        for (const Value &row : *answer.find("scale")->items())
            text += row.find("value")->plain() + ' ';
        return text;
    };
    // What the overlay tells about an address.
    const auto find = [&](uint64_t offset)
    {
        CodeComparer comparer(desk.program);
        const uint64_t base = desk.program.image.base;
        const std::optional<Color> color =
            overlay.content
                ? find_color(overlay.look, *overlay.content,
                             overlay.content->find({base + offset, base + offset}, base, comparer))
                : std::nullopt;
        return color ? color->text() : "-";
    };

    const Value nothing = desk.ask("overlay");
    check_text(show(nothing), "false false -", "nothing is shown at first");
    const std::string viridis = R"(["#440154","#482878","#3e4989","#31688e","#26828e","#1f9e89",)"
                                R"("#35b779","#6ece58","#b5de2b","#fde725"])";
    const std::string usual =
        R"({"colors":"frequency","palette":"viridis","stops":)" + viridis +
        R"(,"opacity":40,"automatic":true,"unobserved":true,"views":["disassembly",)"
        R"("pseudocode","functions"],"palettes":{"viridis":)";
    check_text(get(nothing, {"look"}).substr(0, usual.size()), usual, "the usual look");
    check_text(get(nothing, {"look", "palettes", "viridis"}) +
                   get(nothing, {"look", "palettes", "grays"}),
               viridis + R"(["#404040","#f0f0f0"])", "the colors of all palettes");
    check_text(error_of(desk.ask("overlay", 0, R"({"coverage":{}})")), "\"no-recording\"",
               "nothing can be shown yet");

    desk.wait(desk.attach(folder + "/programs.rxt"));
    check_text(error_of(desk.ask("overlay", 1, R"({"coverage":{}})")), "\"ambiguous\"",
               "nobody knows which program is meant");
    desk.ask("select", 1, R"({"all_spaces":true})");
    check(overlay.version == 0, "nothing was drawn");
    const Value shown = desk.ask("overlay", 1, R"({"coverage":{}})");
    check_text(show(shown) + '/' + get(shown, {"coverage", "retired"}), "true true - 5 18/16",
               "the coverage of a recording");
    check_text(scale(shown), "1 8 ", "the numbers of its colors");
    check_text(find(0x1000) + find(0x1001) + find(0x1002) + find(0x1004),
               "#440154#fde725-" + attempted_color.text(), "colors of addresses");
    const uint64_t version = overlay.version, revision = desk.session.revision();
    check(version == 1, "it is drawn once");
    desk.ask("events", 0, R"({"count":true})");
    desk.ask("describe", 0, R"({"name":"Other"})");
    desk.ask("bookmarks", 0, R"({"set":2})");
    check(overlay.version == version && desk.session.revision() > revision,
          "most questions change nothing about it");
    check_text(show(desk.ask("overlay")), "true true - 5 18", "asking changes nothing");
    check(overlay.version == version, "nor does it draw anything");

    // The part of a recording that the user looks at.
    desk.ask("select", 0, R"({"events":"0:9"})");
    check(overlay.version == version + 1, "another part is drawn");
    check_text(show(desk.ask("overlay")), "true true - 3 5", "a part of the recording");
    desk.ask("select", 0, R"({"everything":true})");
    const Value timed = desk.ask("overlay", 0, R"({"coverage":{"events":"9:"},"colors":"first"})");
    check_text(show(timed) + ' ' + scale(timed), "true true - 4 13 9 10 15 17 ",
               "the order of a part");
    check_text(find(0x1000) + find(0x1001), "-#440154", "the first address of that part");

    // The look alone.
    const Value look = desk.ask("overlay", 0, R"({"colors":"observed","palette":["#000000",
        "#FFffff"],"opacity":60,"unobserved":false,"views":["functions"],
        "background":"#202020"})");
    check_text(show(look) + get(look, {"look", "colors"}) + get(look, {"look", "palette"}) +
                   get(look, {"look", "stops"}) + get(look, {"look", "opacity"}) +
                   get(look, {"look", "unobserved"}) + get(look, {"look", "views"}) +
                   get(look, {"scale"}),
               R"(true true - 4 13"observed"null["#000000","#ffffff"]60false["functions"][])",
               "another look");
    check_text(find(0x1001) + find(0x1002), observed_color.text() + '-', "only what was observed");
    check_text(get(desk.ask("overlay", 0, R"({"opacity":0})"), {"look", "opacity"}), "25",
               "an opacity for a dark background");

    // Mistakes change nothing.
    const std::string before = desk.ask("overlay").json();
    for (const char *options :
         {R"({"colors":"red"})", R"({"palette":"red"})", R"({"palette":["#000000"]})",
          R"({"palette":[]})", R"({"opacity":3})", R"({"opacity":96})", R"({"views":["graph"]})",
          R"({"background":"dark"})", R"({"off":true,"coverage":{}})", R"({"coverage":3})",
          R"({"coverage":{"recorded":true}})", R"({"coverage":{"count":true}})", R"({"other":1})",
          R"({"coverage":{"from":1}})", R"({"coverage":{"module":0}})"})
        check_text(error_of(desk.ask("overlay", 0, options)), "\"invalid\"",
                   std::string("options that are wrong: ") + options);
    check_text(error_of(desk.ask("overlay", 1, R"({"colors":"first"})")), "\"invalid\"",
               "a recording without coverage");
    check_text(error_of(desk.ask("overlay", 7, R"({"coverage":{}})")), "\"no-recording\"",
               "a recording that does not exist");
    check_text(desk.ask("overlay").json(), before, "mistakes change nothing");

    // Several recordings, of which some can be gone later.
    const auto attach = [&](const char *name, const std::string &offsets)
    {
        write_offsets(place.root / name, offsets);
        desk.wait(desk.attach(place.root / name));
    };
    attach("a.txt", "0133");
    desk.ask("select", 2, R"({"base":"0x400000"})");
    attach("b.txt", "02");
    desk.ask("select", 3, R"({"base":"0x400000"})");
    const Value several =
        desk.ask("overlay", 0, R"({"coverage":{"recordings":[2,3]},"colors":"frequency"})");
    check_text(show(several) + get(several, {"coverage", "retired"}), "true true - 4 6null",
               "two recordings");
    const std::string first = R"({"coverage":{"recordings":[2,3]},"colors":"first"})";
    check_text(error_of(desk.ask("overlay", 0, first)), "\"invalid\"",
               "events of two recordings have no order");
    check_text(error_of(desk.ask("overlay", 0, R"({"colors":"first"})")), "\"invalid\"",
               "nor does what is shown");
    check_text(show(desk.ask("overlay", 2, R"({"coverage":{"without":3},"colors":"first"})")),
               "true true - 2 3", "what only one of them has");
    desk.ask("overlay", 0, R"({"coverage":{"all_recordings":true},"colors":"frequency"})");
    check_text(show(desk.ask("overlay")), "true true - 6 24", "all recordings");
    desk.ask("detach", 3);
    check_text(show(desk.ask("overlay")), "true true - 5 22", "without one of them");
    desk.ask("overlay", 2, R"({"coverage":{}})");
    check_text(show(desk.ask("overlay")), "true true - 3 4", "one recording again");
    desk.ask("detach", 2);
    check_text(show(desk.ask("overlay")), "true false no-recording", "it is gone");
    check(!overlay.content && find(0x1000) == "-", "it has no colors");

    // What the active recording has, even while another one is loaded.
    desk.ask("overlay", 0, R"({"coverage":{}})");
    write_trace(place.root / "long.txt", 300000);
    const uint64_t number = desk.attach(place.root / "long.txt");
    check_text(show(desk.ask("overlay")), "true true - 5 18", "the active recording is another");
    desk.ask("select", number, "{}");
    desk.wait(number);
    check_text(show(desk.ask("overlay")), "true false unmapped", "nothing about the program");
    desk.ask("select", 1, "{}");
    check_text(show(desk.ask("overlay")), "true true - 5 18", "the first one is active again");
    desk.program.image.base = 0x7000000;
    desk.session.set_program(desk.program.image);
    // This can be done already.
    const std::string mapped_again = show(desk.ask("overlay"));
    check(mapped_again == "true false loading" || mapped_again == "true true - 5 18",
          "while it is mapped again: " + mapped_again);
    desk.wait(1);
    check_text(show(desk.ask("overlay")) + find(0x1001), "true true - 5 18#ffffff",
               "the program has moved");
    // It is drawn before the session knows about it.
    desk.program.image.base = 0x8000000;
    check_text(find(0x1001), "#ffffff", "a program that has just moved");

    const uint64_t last = overlay.version;
    const Value off = desk.ask("overlay", 0, R"({"off":true})");
    check_text(show(off) + get(off, {"look", "colors"}), "false false -\"frequency\"",
               "it is off, but the look stays");
    check(overlay.version == last + 1 && !overlay.content, "the colors are gone");
    desk.ask("select", 1, R"({"events":"0:9"})");
    check(overlay.version == last + 1, "nothing is left to draw");
}

// The cache trusts the time of a file only when it is not new.
void make_old(const fs::path &path)
{
    fs::last_write_time(path, fs::file_time_type::clock::now() - std::chrono::hours(48));
}

// What another session of the same database finds.
void test_restoring(const std::string &folder, const Place &place)
{
    fs::copy_file(folder + "/programs.rxt", place.root / "programs.rxt");
    {
        Desk desk(place, "/kept.i64");
        const uint64_t kept = desk.attach(place.root / "programs.rxt");
        const uint64_t other = desk.attach(folder + "/machine.rxt");
        const uint64_t temporary = desk.attach(folder + "/contexts.rxt", R"({"temporary":true})");
        desk.wait(kept);
        desk.wait(other);
        desk.wait(temporary);
        desk.ask("select", kept, R"({"spaces":[2],"window":0})");
        desk.ask("describe", kept, R"({"name":"Kept"})");
        desk.ask("describe", temporary, R"({"name":"Temporary"})");
        desk.ask("select", other);
        check_text(rows(desk.ask("list"), {"name", "temporary"}),
                   "Kept no, machine no, Temporary yes", "attachments of both kinds");
        // Another database knows nothing of it.
        Desk another(place, "/another.i64");
        check_text(get(another.ask("list"), {"rows"}), "[]", "databases are separate");
        const uint64_t same = another.attach(place.root / "programs.rxt");
        check_text(get(another.wait(same), {"mapping"}), "\"ambiguous\"",
                   "a choice belongs to one database");
        check_text(get(another.ask("status"), {"labels", "name"}), "\"Kept\"",
                   "a name belongs to the recording");
        // It is saved under another name, and what was attached goes along.
        another.session.set_database("/renamed.i64");
        another.ask("select", same, R"({"spaces":[2]})");
        check_text(get(Desk(place, "/renamed.i64").wait(1), {"choice"}), R"({"spaces":[2]})",
                   "a database with a new name");
        check_text(get(Desk(place, "/another.i64").wait(1), {"choice"}), "{}",
                   "the database with the old name");
        another.ask("detach", same);
        check_text(get(desk.ask("status", kept), {"mapping"}), "\"verified\"",
                   "nothing changes for the first one");
    }
    const auto describe = [](Desk &desk)
    {
        const Value first = desk.wait(1);
        desk.wait(2);
        return rows(desk.ask("list"), {"name", "status", "mapping", "active", "file"}) + ' ' +
               get(first, {"choice"}) + get(first, {"scope"}) + get(first, {"warnings"});
    };
    {
        Desk desk(place, "/kept.i64");
        check_text(describe(desk),
                   "Kept ready verified no present, machine ready unmapped yes present "
                   R"({"spaces":[2]}{"window":0}[])",
                   "the next session");
    }
    // Who removes the cache does not lose this, and the program can move.
    Cache::remove_all(place.cache());
    {
        Desk desk(place, "/kept.i64", 0x400000);
        check_text(describe(desk),
                   "Kept ready verified no present, machine ready unmapped yes present "
                   R"({"spaces":[2]}{"window":0}[])",
                   "a session without the cache");
        check_text(rows(desk.ask("events", 1, R"({"address":"0x401003"})"), {"event"}), "13",
                   "events at another address");
        desk.program.image.base = 0x7000000;
        desk.session.set_program(desk.program.image);
        // This can be done already.
        const Value mapped_again = desk.ask("events", 1, R"({"address":"0x7001003"})");
        check(!mapped_again.find("error") || error_of(mapped_again) == "\"loading\"",
              "while it is mapped again: " + mapped_again.json());
        desk.wait(1);
        check_text(rows(desk.ask("events", 1, R"({"address":"0x7001003"})"),
                        {"event", "database_address"}),
                   "13 0x7001003", "events after the program was moved");
        // Moved while it still loads.
        desk.session.reload(1);
        desk.program.image.base = 0x8000000;
        desk.session.set_program(desk.program.image);
        desk.wait(1);
        check_text(rows(desk.ask("events", 1, R"({"address":"0x8001003"})"), {"event"}), "13",
                   "a program that moves while the recording is loaded");
    }
    // The file can move, too.
    fs::rename(place.root / "programs.rxt", place.root / "moved.rxt");
    {
        Desk desk(place, "/kept.i64");
        const Value status = desk.wait(1);
        check_text(get(status, {"status"}) + get(status, {"labels", "name"}),
                   "\"failed\"\"programs\"", "a missing file");
        const uint64_t moved = desk.attach(place.root / "moved.rxt");
        const Value found = desk.wait(moved);
        check_text(get(found, {"choice"}) + get(found, {"scope"}) + get(found, {"mapping"}) +
                       get(found, {"labels", "name"}),
                   R"({"spaces":[2]}{"window":0}"verified""Kept")", "the moved file has it all");
        check_text(rows(desk.ask("list"), {"name", "active"}), "machine yes, Kept no",
                   "the missing one is gone");
        // The same contents at another place.
        fs::copy_file(place.root / "moved.rxt", place.root / "copy.rxt");
        const uint64_t copy = desk.attach(place.root / "copy.rxt");
        const Value twin = desk.wait(copy);
        check_text(get(twin, {"status"}) + get(twin, {"failure"}),
                   "\"failed\"\"this recording is attached already, as number " +
                       std::to_string(moved) + "\"",
                   "a second copy");
        desk.ask("detach", copy);
    }
    // Somebody else has told the cache where another copy is.
    make_old(place.root / "copy.rxt");
    Cache::create(place.cache())->add(place.root / "copy.rxt");
    fs::remove(place.root / "moved.rxt");
    {
        Desk desk(place, "/kept.i64");
        const Value status = desk.wait(2);
        check_text(get(status, {"status"}) + get(status, {"choice"}), R"("ready"{"spaces":[2]})",
                   "a copy that the cache knows");
        check(get(status, {"path"}).find("copy.rxt") != std::string::npos &&
                  get(status, {"warnings"}).size() > 4,
              "where the copy is");
    }
}

// What concerns all databases of a user.
void test_management(const std::string &folder, const Place &place)
{
    const fs::path first = place.root / "a.rxt", second = place.root / "b.txt";
    fs::copy_file(folder + "/machine.rxt", first);
    write_trace(second, 20);
    make_old(first);
    make_old(second);
    Desk desk(place, "/one.i64"), other(place, "/two.i64");
    const std::vector<const char *> file = {"name", "file", "usable", "databases", "recording"};
    check_text(get(desk.ask("known"), {"rows"}) + get(desk.ask("cache"), {"rows"}), "[][]",
               "nothing is known yet");
    desk.wait(desk.attach(first));
    desk.ask("describe", 0, R"({"name":"Boot","tags":["x"]})");
    other.wait(other.attach(first));
    const uint64_t trace = other.attach(second);
    other.wait(trace);
    const Value kept = other.ask("select", trace, R"({"keep_active":true,"events":"5:"})");
    check_text(get(kept, {"active"}) + get(kept, {"scope"}), R"(false{"events":"5:"})",
               "a change of a recording that is not the active one");
    const Value known = desk.ask("known");
    check_text(rows(known, file), "Boot present yes 2 1, b present yes 1 -", "known files");
    check_text(get(known.find("rows")->items()->front(), {"tags"}), R"(["x"])", "their tags");

    const Value cache = desk.ask("cache");
    check_text(get(cache, {"place"}), Value::text(place.cache().u8string()).json(),
               "where the cache is");
    check(cache.find("rows")->items()->size() == 2, "what the cache has: " + cache.json());
    check_text(error_of(desk.ask("cache", 0, R"({"remove":"no key"})")), "\"invalid\"",
               "an entry that the cache does not have");
    check_text(error_of(desk.ask("cache", 0, R"({"remove_all":true,"remove_stale":true})")),
               "\"invalid\"", "two orders at once");
    fs::remove(second);
    check_text(rows(desk.ask("known"), file), "Boot present yes 2 1, b missing yes 1 -",
               "the cache replaces a file");
    check_text(rows(desk.ask("cache", 0, R"({"remove_stale":true})"), {"format", "instructions"}),
               "rxt " + get(desk.ask("status"), {"details", "instructions"}),
               "without the missing file");
    check_text(rows(desk.ask("known"), file), "Boot present yes 2 1, b missing no 1 -",
               "a file that is lost");
    check_text(get(desk.ask("cache", 0, R"({"remove_all":true})"), {"rows"}), "[]",
               "an empty cache");
    check(fs::exists(first), "recordings stay");
    check_text(get(desk.ask("status"), {"status"}), "\"ready\"", "and can be used");

    Program program(0x10000);
    Session poor("", program.image, Session::Places{});
    const auto ask = [&](const char *name)
    {
        return parse_json(answer(poor, program, {name, 0, "", ""},
                                 [](const std::function<void(Progress *)> &work)
                                 { work(nullptr); }));
    };
    check_text(error_of(ask("cache")) + get(ask("known"), {"rows"}), "\"storage\"[]",
               "a session without places");
}

void test_changes(const Place &place)
{
    // A trace without modules, so that somebody tells the address.
    const fs::path path = place.root / "trace.txt";
    write_trace(path, 100);
    make_old(path);
    Desk desk(place, "/changes.i64");
    const uint64_t number = desk.attach(path);
    check_text(get(desk.wait(number), {"mapping"}), "\"unmapped\"", "a trace without modules");
    const Value chosen = desk.ask("select", 0, R"({"base":"0x401000"})");
    check_text(get(chosen, {"mapping"}) + get(chosen, {"program", "address"}),
               "\"manual\"\"0x401000\"", "the address of the program");
    check_text(get(desk.ask("events", 0, R"({"address":"0x10100","count":true})"), {"count"}), "10",
               "events at a chosen address");

    fs::rename(path, place.root / "away.txt");
    check_text(get(desk.ask("status"), {"file"}) + get(desk.ask("status"), {"mapping"}),
               "\"missing\"\"manual\"", "what was loaded can be used without its file");
    fs::rename(place.root / "away.txt", path);
    check_text(get(desk.ask("status"), {"file"}), "\"present\"", "the file is back");

    write_trace(path, 50);
    const Value stale = desk.ask("status");
    check_text(get(stale, {"file"}) + get(stale, {"mapping"}), "\"changed\"\"stale\"",
               "a file that was changed");
    check_text(error_of(desk.ask("events", 0, R"({"address":"0x10100"})")), "\"stale\"",
               "addresses of the program mean nothing then");
    check_text(get(desk.ask("events", 0, R"({"count":true})"), {"count"}), "100",
               "what was loaded is still there");
    check_text(error_of(desk.ask("select", 0, R"({"base":"0x401000"})")), "\"stale\"",
               "a new choice does not hide it");
    check(desk.attach(path) == number, "the same file has the same number");
    const Value loaded = desk.wait(number);
    check_text(get(loaded, {"status"}) + get(loaded, {"mapping"}) + get(loaded, {"choice"}),
               // Such a trace does not tell whether it is complete.
               R"("partial""unmapped"{})", "the new contents have no choice yet");
    check(get(loaded, {"warnings"}).find("not the recording") != std::string::npos,
          "the user is told");
    check_text(get(desk.ask("events", 0, R"({"count":true})"), {"count"}), "50",
               "the new contents");

    // Only the cache still has it.
    make_old(path);
    desk.session.reload(uint32_t(number));
    desk.wait(number);
    fs::remove(path);
    desk.session.reload(uint32_t(number));
    const Value converted = desk.wait(number);
    check_text(get(converted, {"status"}) + get(converted, {"file"}), "\"partial\"\"missing\"",
               "a trace that only the cache has");

    // Neither a place for the cache nor one for the workspace.
    std::ofstream(place.root / "blocked") << "a file";
    Program program(0x10000);
    write_trace(path, 30);
    Session poor("/poor.i64", program.image,
                 Session::Places{place.root / "blocked", place.root / "blocked" / "traces.sqlite"});
    const uint32_t attached = poor.attach(path, false);
    while (poor.find(attached)->job)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        poor.update();
    }
    const Attachment &attachment = *poor.find(attached);
    check(attachment.state == Attachment::State::ready && attachment.loaded &&
              attachment.loaded->store().events() == 30 && attachment.warnings.size() == 1,
          "a recording can be used without a cache");
    check(!poor.problem().empty(), "that the session is lost is told");
}

void test_cancelling(const Place &place)
{
    const fs::path path = place.root / "long.txt";
    write_trace(path, 3000000);
    Desk desk(place, "/cancel.i64");
    const uint64_t number = desk.attach(path);
    check_text(get(desk.ask("status"), {"status"}), "\"loading\"", "a long trace");
    check_text(error_of(desk.ask("events")), "\"loading\"", "events are not there yet");
    const auto start = std::chrono::steady_clock::now();
    check_text(get(desk.ask("cancel", number), {"was_loading"}), "true", "cancelling");
    const Value status = desk.ask("status");
    check(std::chrono::steady_clock::now() - start < std::chrono::milliseconds(250),
          "nobody waits for a cancelled job");
    check_text(get(status, {"status"}), "\"cancelled\"", "it is cancelled");
    check_text(get(desk.ask("cancel"), {"was_loading"}), "false", "nothing is left to cancel");
    // It can be tried again, and thrown away in the middle.
    check(desk.attach(path) == number, "the same number again");
    check_text(get(desk.ask("status"), {"status"}), "\"loading\"", "the second try");
    desk.ask("detach", number);
    check_text(get(desk.ask("list"), {"rows"}), "[]", "detached while it was loaded");
    // The session ends in the middle of a job.
    desk.attach(path);
}
} // namespace

int main(int argc, char **argv)
{
    if (argc != 3)
    {
        std::fprintf(stderr, "usage: %s FIXTURES DIRECTORY\n", argv[0]);
        return 2;
    }
    const std::string folder = argv[1];
    const fs::path root = argv[2];
    test_json();
    test_options();
    test_workspace(root / "workspace");
    test_answers(folder, Place(root / "answers"));
    test_several(folder, Place(root / "several"));
    test_functions(folder, Place(root / "functions"));
    test_overlay(folder, Place(root / "overlay"));
    test_bookmarks(folder, Place(root / "bookmarks"));
    test_states(folder, Place(root / "states"));
    test_values(folder, Place(root / "values"));
    test_restoring(folder, Place(root / "restoring"));
    test_management(folder, Place(root / "management"));
    test_changes(Place(root / "changes"));
    test_cancelling(Place(root / "cancelling"));
    fs::remove_all(root);
    if (!failures)
        std::printf("trace session tests passed\n");
    return failures != 0;
}
