const std = @import("std");

// Options are named after the C macros: `zig build -DHYDRO_NO_PQ` works like `cc -DHYDRO_NO_PQ`.
const switches = [_][2][]const u8{
    .{ "HYDRO_NO_PQ", "Only the symmetric functions, for small microcontrollers" },
    .{ "HYDRO_NO_UOV_EXPANDED", "Leave out expanded signing keys" },
    .{ "HYDRO_STRICT_C99", "Plain C99, with only the four freestanding headers" },
    .{ "HYDRO_PLATFORM_EXTENSIONS", "Use the entropy source and SIMD of the platform without a C library" },
    .{ "HYDRO_NO_PLATFORM_TRNG", "The application injects the entropy" },
    .{ "HYDRO_CUSTOM_RANDOM", "The application provides hydro_random_custom_fill()" },
    .{ "HYDRO_CUSTOM_RANDOM_LOCK", "The application provides hydro_random_custom_lock() and _unlock()" },
    .{ "HYDRO_CUSTOM_ABORT", "The application provides hydro_custom_abort()" },
    .{ "HYDRO_CUSTOM_MEMORY", "The application provides hydro_custom_memcpy(), _memmove() and _memset()" },
    .{ "HYDRO_DEBUG_MISUSE", "The application provides hydro_debug_misuse()" },
};

const warnings = [_][]const u8{ "-std=c99", "-Wall", "-Wextra", "-pedantic", "-Werror" };
const test_hooks = [_][]const u8{ "-DHYDRO_TEST_HOOKS", "-DHYDRO_NO_PLATFORM_TRNG" };
const api_hooks = [_][]const u8{ "-DHYDRO_TEST_HOOKS", "-DHYDRO_CUSTOM_ABORT", "-DHYDRO_CUSTOM_RANDOM_LOCK", "-DHYDRO_DEBUG_MISUSE" };
const api = [_][]const u8{ "tests/test_api.c", "hydrogen.c" };

// Same programs and options as `make check`: only the tag length comes from the command line.
// Those with `shared_lib` link one build of the library with the default options, like the Makefile's libhydrogen.a.
const tests = [_]struct { name: []const u8, files: []const []const u8, flags: []const []const u8 = &.{}, shared_lib: bool = false, output: ?[]const u8 = "all good" }{
    .{ .name = "test_vectors", .files = &.{ "tests/test_vectors.c", "hydrogen.c" }, .flags = &test_hooks },
    .{ .name = "test_api_default", .files = &.{"tests/test_api.c"}, .shared_lib = true },
    .{ .name = "test_api_fork", .files = &api, .flags = &(test_hooks ++ .{"-DHYDRO_DEBUG_MISUSE"}) },
    .{ .name = "test_api_custom", .files = &api, .flags = &(api_hooks ++ .{ "-DHYDRO_CUSTOM_RANDOM", "-DHYDRO_INTERNAL_RNG_AUTO_RESEED=1" }) },
    .{ .name = "test_api_notrng", .files = &api, .flags = &(api_hooks ++ .{"-DHYDRO_NO_PLATFORM_TRNG"}) },
    .{ .name = "test_api_strict", .files = &api, .flags = &.{ "-DHYDRO_STRICT_C99", "-DHYDRO_TEST_HOOKS", "-DHYDRO_CUSTOM_ABORT", "-DHYDRO_CUSTOM_RANDOM" } },
    .{ .name = "test_api_strictmem", .files = &api, .flags = &(api_hooks ++ .{ "-DHYDRO_STRICT_C99", "-DHYDRO_NO_PLATFORM_TRNG", "-DHYDRO_CUSTOM_MEMORY" }) },
    // These include hydrogen.c, because they need internal functions.
    .{ .name = "test_pq", .files = &.{"tests/test_pq.c"}, .flags = &.{"-Wno-unused-function"} },
    .{ .name = "test_std", .files = &.{"tests/test_std.c"}, .flags = &.{"-Wno-unused-function"} },
    .{ .name = "test_internal", .files = &.{"tests/test_internal.c"}, .flags = &.{"-Wno-unused-function"} },
    .{ .name = "test_account_store", .files = &.{"tests/test_account_store.c"}, .shared_lib = true },
    .{ .name = "test_lora_static_psk", .files = &.{"tests/test_lora_static_psk.c"}, .shared_lib = true },
    .{ .name = "test_udp_tunnel", .files = &.{"tests/test_udp_tunnel.c"}, .shared_lib = true },
    // These examples only report success with their exit code.
    .{ .name = "pair", .files = &.{"examples/pair.c"}, .shared_lib = true, .output = null },
    .{ .name = "quic_key_update", .files = &.{"examples/quic_key_update.c"}, .shared_lib = true, .output = null },
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const tagbytes = b.fmt("{d}", .{b.option(u8, "HYDRO_TAGBYTES", "The length of every tag: 32 (the default), 24, 16 or 8") orelse 32});

    const wasm = target.result.cpu.arch.isWasm();
    const libc = !wasm and target.result.os.tag != .freestanding;

    const lib = b.addLibrary(.{
        .name = "hydrogen",
        .linkage = .static,
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = libc,
            .unwind_tables = if (libc) null else .none, // or ARM firmware would need an unwinder
        }),
    });
    lib.root_module.addCSourceFile(.{
        .file = b.path("hydrogen.c"),
        .flags = if (wasm) &.{ "-std=c99", "-fhosted" } else &.{"-std=c99"},
    });
    if (wasm) lib.root_module.addSystemIncludePath(b.path("tests/wasm/minilibc/include")); // headers only: the application links a C library

    // The installed header defines the options, so programs see the same sizes and functions as the library.
    lib.root_module.addCMacro("HYDRO_TAGBYTES", tagbytes);
    var config = b.fmt("#define HYDRO_TAGBYTES {s}\n", .{tagbytes});
    for (switches) |s| {
        const name, const description = s;
        if (b.option(bool, name, description) orelse false) {
            lib.root_module.addCMacro(name, "1");
            config = b.fmt("{s}#define {s} 1\n", .{ config, name });
        }
    }
    const header = b.addWriteFiles().add("hydrogen.h", b.fmt("#ifndef HYDROGEN_H\n{s}#endif\n\n{s}", .{ config, @embedFile("hydrogen.h") }));
    lib.installHeader(header, "hydrogen.h");
    b.installArtifact(lib);

    const examples_step = b.step("examples", "Build the example programs");
    const test_step = b.step("test", "Run the tests, much faster with --release=safe");
    if (!libc or target.result.os.tag == .windows) {
        const fail = b.addFail("The examples and the tests need a POSIX system");
        examples_step.dependOn(&fail.step);
        test_step.dependOn(&fail.step);
        return;
    }

    for ([_][]const u8{ "pair", "quic_key_update" }) |name| {
        const exe = b.addExecutable(.{
            .name = name,
            .root_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true }),
        });
        exe.root_module.addCSourceFile(.{ .file = b.path(b.fmt("examples/{s}.c", .{name})), .flags = &warnings });
        exe.root_module.linkLibrary(lib);
        examples_step.dependOn(&b.addInstallArtifact(exe, .{}).step);
    }

    const shared_lib = b.addLibrary(.{
        .name = "hydrogen_test",
        .linkage = .static,
        .root_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true }),
    });
    shared_lib.root_module.addCMacro("HYDRO_TAGBYTES", tagbytes);
    shared_lib.root_module.addCSourceFile(.{ .file = b.path("hydrogen.c"), .flags = &warnings });

    for (tests) |t| {
        const exe = b.addExecutable(.{
            .name = t.name,
            .root_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true }),
        });
        exe.root_module.addIncludePath(b.path("."));
        exe.root_module.addCMacro("HYDRO_TAGBYTES", tagbytes);
        exe.root_module.addCSourceFiles(.{
            .files = t.files,
            .flags = std.mem.concat(b.allocator, []const u8, &.{ &warnings, t.flags }) catch @panic("OOM"),
        });
        if (t.shared_lib) exe.root_module.linkLibrary(shared_lib);
        const run = b.addRunArtifact(exe);
        run.skip_foreign_checks = true; // other CPUs need -fqemu
        // Matching stdout also checks the exit code, and shows stdout when a test fails.
        if (t.output) |output| run.expectStdOutMatch(output) else run.expectExitCode(0);
        test_step.dependOn(&run.step);
    }
}
