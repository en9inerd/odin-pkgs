# Targets:
#   make                     check, test, and build examples
#   make test                test every package (use -j for parallel packages)
#   make test/http/client    test one package (also check/<pkg>)
#   make test T=name,...     run only the named tests (e.g. T=middleware.test_cors)
#   make examples            build examples into .bin/
#   make run-api             build and run examples/api
#   make clean

ODIN  ?= odin
BIN   := .bin
FLAGS := -collection:pkgs=$(CURDIR) -vet -strict-style -vet-tabs -disallow-do -warnings-as-errors

PKGS := \
	realip \
	ratelimit \
	retry \
	validator \
	http/httptest \
	http/middleware \
	http/httpjson \
	http/auth \
	http/client

EXAMPLES := examples/api

TEST_FLAGS := -define:ODIN_TEST_LOG_LEVEL=warning
ifdef T
TEST_FLAGS += -define:ODIN_TEST_NAMES=$(T)
endif

flat = $(subst /,_,$(1))

.PHONY: all check test examples clean run-api help
.DEFAULT_GOAL := all

all: check test examples

check: $(addprefix check/,$(PKGS))
test: $(addprefix test/,$(PKGS))
examples: $(addprefix build/,$(EXAMPLES))

$(BIN):
	@mkdir -p $(BIN)

define pkg_rules
.PHONY: check/$(1) test/$(1)
check/$(1):
	@echo "check $(1)"
	@$(ODIN) check $(1) -no-entry-point $(FLAGS)
test/$(1): | $(BIN)
	@echo "test  $(1)"
	@$(ODIN) test $(1) $(FLAGS) $(TEST_FLAGS) -out:$(BIN)/test_$(call flat,$(1))
endef

define example_rules
.PHONY: build/$(1)
build/$(1): | $(BIN)
	@echo "build $(1)"
	@$(ODIN) build $(1) $(FLAGS) -out:$(BIN)/$(call flat,$(1))
endef

$(foreach p,$(PKGS),$(eval $(call pkg_rules,$(p))))
$(foreach e,$(EXAMPLES),$(eval $(call example_rules,$(e))))

run-api: build/examples/api
	./$(BIN)/examples_api

clean:
	rm -rf $(BIN)

help:
	@sed -n 's/^# \{0,1\}//p' $(firstword $(MAKEFILE_LIST)) | sed -n '1,9p'
