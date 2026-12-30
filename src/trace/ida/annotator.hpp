#pragma once
#include "../note_request.hpp"
#include "decompiler.hpp"
#include <chrono>
#include <future>
#include <map>
#include <set>

namespace chernobog::trace::ida
{
// Adds the notes of a recording to the pseudocode when the decompiler has
// written it. They are only in this text and not in the database. Reading the
// recording can take longer than people want to wait for the text. Then it goes
// on in another thread, and the text is written again when the notes are ready.
class Annotator
{
  public:
    // The number of the database in IDA. The others must live longer.
    Annotator(int64_t database, const Session &session, DatabaseReader &reader)
        : database_(database), session_(session), reader_(reader)
    {
    }
    ~Annotator();
    Annotator(const Annotator &) = delete;
    Annotator &operator=(const Annotator &) = delete;

    // Lets the decompiler write all texts again when the notes for them can have
    // changed.
    void update();

  private:
    // What the recording tells about a text. The destructor waits for the
    // thread.
    struct Reading
    {
        NoteOrder order;
        Progress progress;
        // Not valid when nothing is being read.
        std::future<NoteFacts> job;
        // Missing until it was read, or with a problem.
        std::optional<NoteFacts> facts;
        std::string problem;

        bool is_running() const { return job.valid(); }
        bool is_ready(std::chrono::milliseconds patience) const
        {
            return job.wait_for(patience) == std::future_status::ready;
        }
        void start();
        // Takes the result, for which it waits.
        void finish();
    };
    // What the decompiler made of a function. When it decompiles a function
    // again, windows can still show what it made before. So there can be several
    // of a function, whose texts differ.
    struct Entry
    {
        // Null when there is a problem with the recording.
        std::shared_ptr<Reading> reading;
        std::vector<Note> notes;
        // Grows with every use of any function.
        uint64_t last_use = 0;
    };

    static ssize_t idaapi on_decompiler(void *annotator, hexrays_event_t event, va_list arguments);
    static int idaapi on_timer(void *annotator);
    void rewrite_all();

    void annotate(cfunc_t &function);
    // Null when nobody has asked for the same.
    std::shared_ptr<Reading> find_reading(const NoteOrder &order) const;
    // Stops reading what no other entry needs, without waiting for the end.
    void release(Entry &entry);
    void forget_old();
    // Finishes what is ready, and writes the texts again that waited for it.
    void collect();
    // Adds what is known about the line under the mouse.
    void explain(vdui_t &view, qstring &hint, int &important_lines) const;

    const int64_t database_;
    const Session &session_;
    DatabaseReader &reader_;
    // Whether the texts have notes. Only then the decompiler tells about them.
    bool is_wanted_ = false;
    // Whether texts get no notes now, and what windows show whose text was
    // written meanwhile.
    bool is_quiet_ = false;
    std::set<const cfunc_t *> shown_;
    qtimer_t timer_ = nullptr;
    // Of the settings and of the session, when the texts were written.
    uint64_t version_ = 0, selection_ = 0, uses_ = 0;
    // The keys may not exist any more.
    std::map<const cfunc_t *, Entry> entries_;
    // Those that still notice that they were cancelled.
    std::vector<std::shared_ptr<Reading>> stopped_;
};
} // namespace chernobog::trace::ida
