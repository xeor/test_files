const std = @import("std");

const Country = struct {
    name: []const u8,
    population: i64,
    languages: []const []const u8,
};

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const args = try std.process.argsAlloc(allocator);
    const path = if (args.len > 1) args[1] else "data/countryinfo.json";
    const raw = try std.fs.cwd().readFileAlloc(allocator, path, 1 << 20);
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, allocator, raw, .{});

    var rows = std.ArrayList(Country).init(allocator);
    var it = parsed.object.iterator();
    while (it.next()) |entry| {
        const info = entry.value_ptr.object;
        var languages = std.ArrayList([]const u8).init(allocator);
        for (info.get("languages").?.array.items) |language| try languages.append(language.string);
        try rows.append(.{ .name = entry.key_ptr.*, .population = info.get("population").?.integer, .languages = languages.items });
    }
    std.mem.sort(Country, rows.items, {}, struct {
        fn gt(_: void, a: Country, b: Country) bool {
            return a.population > b.population;
        }
    }.gt);

    const out = std.io.getStdOut().writer();
    var total: i64 = 0;
    for (rows.items) |c| {
        total += c.population;
        const languages = try std.mem.join(allocator, ", ", c.languages);
        try out.print("{s: <10} {d: >12}  {s}\n", .{ c.name, c.population, languages });
    }
    try out.print("{s: <10} {d: >12}\n", .{ "total", total });
}
