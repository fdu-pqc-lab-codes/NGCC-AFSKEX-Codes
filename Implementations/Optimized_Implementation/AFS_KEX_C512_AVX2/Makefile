CC = gcc
CPPFLAGS ?= -I. -DBWKEM_C512_USE_ICCS_AUXFUNC
CFLAGS ?= -O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -Wpedantic -Wall -Wextra
ASFLAGS ?= -Wa,-I.
DEPFLAGS := -MMD -MP
LDFLAGS ?=
LDLIBS ?=

BUILD_DIR := build
TEST_DIR := ../../../test
KAT_TARGET := ../../../Test_Vector/performance-optimized/KAT_KEX_AFS_KEX_C512_AVX2.txt
KAT_LOCAL := $(BUILD_DIR)/output/KAT_KEX_AFS_KEX_C512_AVX2.txt

CORE_SRC := \
	BWcoding.c \
	cbd.c \
	consts.c \
	indcpa.c \
	kem.c \
	poly.c \
	polyvec.c \
	randombytes_api.c \
	reduce.c \
	iccs_xof_avx2.c \
	sm3x8_avx2.c \
	symmetric-iccs.c \
	verify.c \
	rejsample.c

API_COMMON_SRC := \
	auxfunc.c \
	drng.c \
	KEX_AlgorithmInstance.c

KAT_SRC := KAT_KEX.c
SPEED_SRC := test_speed.c cpucycles.c speed_print.c
vpath %.c $(TEST_DIR)

ASM_SRC := \
	basemul_avx.S \
	invntt_avx.S \
	ntt_avx.S

COMMON_OBJS := $(addprefix $(BUILD_DIR)/,$(CORE_SRC:.c=.o)) \
	$(addprefix $(BUILD_DIR)/,$(API_COMMON_SRC:.c=.o)) \
	$(addprefix $(BUILD_DIR)/,$(ASM_SRC:.S=.o))
KAT_OBJS := $(COMMON_OBJS) $(addprefix $(BUILD_DIR)/,$(KAT_SRC:.c=.o))
SPEED_OBJS := $(COMMON_OBJS) $(addprefix $(BUILD_DIR)/,$(SPEED_SRC:.c=.o))

.PHONY: all kat speed clean

all: $(BUILD_DIR)/kat_kex

kat: $(BUILD_DIR)/kat_kex
	cd $(BUILD_DIR) && ./kat_kex
	mkdir -p $(dir $(KAT_TARGET))
	cp $(KAT_LOCAL) $(KAT_TARGET)
	$(MAKE) clean

speed: $(BUILD_DIR)/test_speed
	./$(BUILD_DIR)/test_speed

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: %.c Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: %.S Makefile | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ASFLAGS) $(DEPFLAGS) -c $< -o $@

# The assembler handles .include directives after preprocessing.
$(BUILD_DIR)/basemul_avx.o $(BUILD_DIR)/invntt_avx.o $(BUILD_DIR)/ntt_avx.o: shuffle.inc

$(BUILD_DIR)/kat_kex: $(KAT_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) $(KAT_OBJS) $(LDLIBS) -o $@

$(BUILD_DIR)/test_speed: $(SPEED_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) $(SPEED_OBJS) $(LDLIBS) -o $@

clean:
	rm -rf $(BUILD_DIR)

-include $(sort $(KAT_OBJS:.o=.d) $(SPEED_OBJS:.o=.d))
