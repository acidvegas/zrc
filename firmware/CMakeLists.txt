cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(zrc)

target_sources(app PRIVATE src/main.c src/mesh.c src/ota.c src/sys.c src/ui.c src/core/core.c lib/monocypher/monocypher.c lib/monocypher/monocypher-ed25519.c)
target_include_directories(app PRIVATE lib/monocypher)
