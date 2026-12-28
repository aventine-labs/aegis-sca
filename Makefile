UNAME_S := $(shell uname -s)

ifneq ($(wildcard ../aegis-core/mk/portable_openssl3.mk),)
  include ../aegis-core/mk/portable_openssl3.mk
  PORTABLE_REL_CFLAGS  := -include $(AEGIS_GLIBC_COMPAT_HPP)
  PORTABLE_REL_LDFLAGS := -static-libstdc++ -static-libgcc -Wl,--as-needed
else
  PORTABLE_REL_CFLAGS  :=
  ifeq ($(UNAME_S),Linux)
    PORTABLE_REL_LDFLAGS := -static-libstdc++ -static-libgcc -Wl,--as-needed
  else
    PORTABLE_REL_LDFLAGS :=
  endif
  define AEGIS_VERIFY_PORTABLE_LINUX_ABI
	@true
  endef
endif

CXX ?= g++
ifeq ($(UNAME_S),Darwin)
  GC_SECTIONS_LDFLAGS := -Wl,-dead_strip
  STRIP_CMD := strip -x
else
  GC_SECTIONS_LDFLAGS := -Wl,--gc-sections
  STRIP_CMD := strip -s
endif

BINARY := bin/aegis-sca
ORACLE := build/aegis-sca-arch30-oracle
OBJDIR := obj
REL_CXXFLAGS := -O3 -ffunction-sections -fdata-sections -std=c++20 -Wall -Wextra -Werror $(PORTABLE_REL_CFLAGS)
ASAN_CXXFLAGS := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -std=c++20 -Wall -Wextra -Werror

.PHONY: all build lint test prove clean

all: build test

$(OBJDIR)/aegis_sca_cli.o: src/native/aegis_sca_cli.cpp include/aegis_sca_engine.hpp include/aegis_sca_policy_kernel.hpp include/aegis_sca_sha256.hpp
	@mkdir -p $(OBJDIR)
	$(CXX) $(REL_CXXFLAGS) -c $< -o $@

$(BINARY): $(OBJDIR)/aegis_sca_cli.o
	@mkdir -p bin
	$(CXX) $(REL_CXXFLAGS) $< -o $@ $(PORTABLE_REL_LDFLAGS) $(GC_SECTIONS_LDFLAGS)
	$(STRIP_CMD) $@
	chmod 755 $@
	$(call AEGIS_VERIFY_PORTABLE_LINUX_ABI,$@)

build: $(BINARY)

lint:
	$(CXX) -fsyntax-only -std=c++20 -Wall -Wextra -Werror src/native/aegis_sca_cli.cpp
	$(CXX) -fsyntax-only -std=c++20 -Wall -Wextra -Werror test/aegis_sca_arch30_oracle.cpp

$(ORACLE): test/aegis_sca_arch30_oracle.cpp include/aegis_sca_engine.hpp include/aegis_sca_policy_kernel.hpp include/aegis_sca_sha256.hpp | $(BINARY)
	@mkdir -p build
	$(CXX) $(ASAN_CXXFLAGS) $< -o $@

test: $(BINARY) $(ORACLE)
	./$(ORACLE)

prove:
	../aegis-core/bin/aegisc prove src/aegis/aegis_sca_policy_kernel.aeg --no-cache

clean:
	rm -rf $(OBJDIR) build/ bin/
