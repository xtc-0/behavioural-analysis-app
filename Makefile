APP = app
CC = clang

BPF_SRC = bpf/network/tls_plaintext.bpf.c
BPF_OBJ = bpf/network/tls_plaintext.bpf.o
SKEL_DIR = headers
SKEL = $(SKEL_DIR)/network.skel.h

SRCS = main/main.c bpf/loaders/loader.c

CFLAGS = -g -O2 -Wall -I$(SKEL_DIR) -Ibpf/loaders -Ibpf
LIBS = -lbpf -lelf -lz

.PHONY: all
all: $(APP)

$(APP): $(SKEL) $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) $(LIBS) -o $(APP)

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

$(BPF_OBJ): $(BPF_SRC) vmlinux
	clang -g -O2 -target bpf -D__TARGET_ARCH_x86 \
		-I bpf -I bpf/network -I headers \
		-c $(BPF_SRC) -o $(BPF_OBJ)

$(SKEL): $(BPF_OBJ)
	mkdir -p $(SKEL_DIR)
	bpftool gen skeleton $(BPF_OBJ) name network > $(SKEL)

.PHONY: run
run: $(APP)
	sudo ./$(APP)

.PHONY: clean
clean:
	rm -rf $(APP) $(BPF_OBJ) $(SKEL_DIR) bpf/vmlinux.h