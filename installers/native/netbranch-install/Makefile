# Makefile|installers/native/netbranch-install/Makefile|rev 4.1.0
CXX := g++
FLAGS := -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -ffile-prefix-map=$(CURDIR)=.
URL := https://raw.githubusercontent.com/marzer/tomlplusplus/v3.4.0/toml.hpp
DIGEST := 6b5172ad4dd6519aec67b919181fa7a38a2234131e5b2afa232dfe444819783e

.PHONY: all clean verify
all: netbranch-install uuidv8
UUIDCLI := ../../../tools/uuidv8
uuidv8: $(UUIDCLI)/main.c $(UUIDCLI)/uuid8.c $(UUIDCLI)/uuid8.h Makefile
	$(CC) -std=c17 -D_GNU_SOURCE $(filter-out -std=c++20,$(FLAGS)) -pie -Wl,-z,relro,-z,now $(filter %.c,$^) -o $@.tmp
	mv -f $@.tmp $@
.PHONY: test-uuidv8
test-uuidv8: uuidv8
	/usr/bin/python3 -IB $(UUIDCLI)/test_uuidv8.py ./uuidv8
netbranch-install: .build/schema.o .build/main.o
	$(CXX) -pie -Wl,-z,relro,-z,now -o $@ $^ -lcrypto

.build:
	mkdir -p $@
.build/toml.hpp: | .build
	curl -4 --proto '=https' --proto-redir '=https' --fail --location --silent --show-error --retry 2 -o $@.new $(URL)
	echo "$(DIGEST)  $@.new" | sha256sum --check -
	mv $@.new $@
verify: .build/toml.hpp
	echo "$(DIGEST)  $<" | sha256sum --check -
.build/schema.o: schema.cpp schema.hpp .build/toml.hpp | verify
	$(CXX) $(FLAGS) -isystem .build -c -o $@ $<
.build/main.o: main.cpp schema.hpp | .build
	$(CXX) $(FLAGS) -c -o $@ $<
clean:
	rm -f .build/schema.o .build/main.o netbranch-install uuidv8 uuidv8.tmp
