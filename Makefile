APP=app
BPF_SRC=bpf/networkdata.bpf.c
BPF_OBJ=networkdata.bpf.o
SRCS=main.c network/loadernwd.c network/dataformat.c


.PHONY: $(APP)
$(APP): skel
	clang -Iheaders $(SRCS) -lbpf -lelf -lnghttp2 -o $(APP)

.PHONY: vmlinux
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > headers/vmlinux.h

.PHONY: bpf
bpf: vmlinux
	clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -Iheaders -c $(BPF_SRC) -o $(BPF_OBJ)

.PHONY: skel
skel: bpf
	bpftool gen skeleton $(BPF_OBJ) name network > headers/network.skel.h

.PHONY: run
run: $(APP)
	sudo ./$(APP)

.PHONY: clean
clean:
	-rm -rf *.o *.skel.h vmlinux.h $(APP)

