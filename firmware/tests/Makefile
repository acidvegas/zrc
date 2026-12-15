# tests - Developed by acidvegas (https://github.com/acidvegas)
# Makefile: host unit tests and fuzzing for the protocol core
#   make        build and run the unit tests (AddressSanitizer + UndefinedBehaviorSanitizer)
#   make fuzz   run the libFuzzer target for FUZZ_SECONDS (default 60)

SRC   = ../src/core/core.c ../lib/monocypher/monocypher.c ../lib/monocypher/monocypher-ed25519.c -lm
INC   = -I../src/core -I../lib/monocypher
FLAGS = -std=c11 -g -O1 -Wall -Wextra -Werror -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
FUZZ_SECONDS ?= 60

test: test_core
	./test_core

test_core: test_core.c $(SRC) ../src/core/core.h ../src/core/wire.h
	gcc $(FLAGS) $(INC) -o $@ test_core.c $(SRC)

fuzz: fuzz_core
	mkdir -p corpus
	./fuzz_core -max_total_time=$(FUZZ_SECONDS) -max_len=256 corpus

fuzz_core: fuzz_core.c $(SRC) ../src/core/core.h ../src/core/wire.h
	clang $(FLAGS) -fsanitize=fuzzer $(INC) -o $@ fuzz_core.c $(SRC)

clean:
	rm -f test_core fuzz_core

.PHONY: test fuzz clean
