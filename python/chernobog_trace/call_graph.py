"""The graph of the calls that a recording has around a function."""

import ida_graph
import ida_kernwin

from .calls import CallGraph, Edge, place_text
from .places import location_text, show_in_disassembly
from .question import ask
from .texts import count_text

TITLE = "Recorded Calls"
# Functions that can still be told apart, and kinds of calls that are asked for.
MOST_FUNCTIONS = 150
MOST_EDGES = 20000
CENTER_COLOR = 0xC0E8FF


def read_graph(number, function):
    """The graph around a function of the database, and the names of what is in it."""
    answer = ask("calls", number, count=True, functions=True, limit=MOST_EDGES)
    modules = {}
    if any(row["database_address"] is None for row in answer["rows"]):
        modules = {row["module"]: row["path"] for row in ask("modules", number)["rows"]}
    edges, names = [], {}
    for row in answer["rows"]:
        edge = Edge(row)
        edges.append(edge)
        for node, name in ((edge.caller, "caller"), (edge.callee, "address")):
            if node not in names:
                names[node] = place_text(row, name, location_text, modules) or "Unknown code"
    graph = CallGraph(edges, ("database", function), MOST_FUNCTIONS)
    graph.is_whole = graph.is_whole and answer["next"] is None
    names.setdefault(graph.nodes[0], location_text(function) or "%#x" % function)
    return graph, names


class CallGraphWindow(ida_graph.GraphViewer):
    """Shows functions, and an edge for all calls from one to another one."""

    def __init__(self, number, function):
        super().__init__(TITLE, close_open=True)
        self.graph, self.names = read_graph(number, function)
        self.numbers = {}
        self.edges = {}

    def OnRefresh(self):
        self.Clear()
        self.numbers = {node: self.AddNode(node) for node in self.graph.nodes}
        self.edges = {}
        for edge in self.graph.edges:
            ends = (self.numbers[edge.caller], self.numbers[edge.callee])
            # Behind a stub, a function can have come to different code.
            if ends not in self.edges:
                self.edges[ends] = []
                self.AddEdge(*ends)
            self.edges[ends].append(edge)
        return True

    def text(self, node):
        calls = self.graph.calls_of(node)
        return "%s\n%s" % (self.names[node], count_text(calls, "call") if calls else "Not called")

    def OnGetText(self, number):
        node = self[number]
        if node == self.graph.nodes[0]:
            return self.text(node), CENTER_COLOR
        return self.text(node)

    def OnHint(self, number):
        node = self[number]
        lines = [self.names[node]]
        for edge in self.graph.edges:
            count = count_text(edge.count, "time")
            if edge.callee == node:
                lines.append("called by %s %s" % (self.names[edge.caller], count))
            if edge.caller == node:
                lines.append("called %s %s" % (self.names[edge.callee], count))
        rest = len(lines) - 20
        return "\n".join(lines[:20] + (["and %d more" % rest] if rest > 0 else []))

    def OnEdgeHint(self, source, target):
        edges = self.edges.get((source, target), ())
        if not edges:
            return None
        parts = [count_text(sum(edge.count for edge in edges), "call")]
        parts.append("from %s" % count_text(sum(edge.sites for edge in edges), "place"))
        indirect = sum(edge.indirect for edge in edges)
        if indirect:
            parts.append("%s indirect" % count_text(indirect, "call"))
        return ", ".join(parts)

    def OnDblClick(self, number):
        kind, *place = self[number]
        if kind == "database":
            show_in_disassembly(place[0], True)
        return True

    def show(self):
        """Opens the window, and tells what it does not have."""
        if not self.Show():
            return False
        if not self.graph.is_whole:
            ida_kernwin.msg(
                "[chernobog][trace] The graph has only the %d nearest functions.\n"
                % len(self.graph.nodes)
            )
        return True
