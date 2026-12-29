nexus-objs := nexus_core.o port.o port_ns.o vref.o team_ref.o
nexus_node_monitor-objs := node_monitor.o query.o attribute.o index.o index_order.o index_journal.o index_store.o volume.o
obj-m := nexus.o area.o nexus_node_monitor.o

KERNEL_SRC  ?= /lib/modules/$(shell uname -r)/build

PWD   := $(shell pwd)

WORKING_DIR ?= $$PWD
MO ?= $(WORKING_DIR)/build/

export EXTRA_CFLAGS := -std=gnu11

default: $(PWD)/Makefile check-sdev
	$(MAKE) -C $(KERNEL_SRC) M=$(WORKING_DIR) MO=$(MO) src=$(PWD) modules

check-sdev:
	@sh $(PWD)/check-sdev.sh

.PHONY: check-sdev

install:
	cp build/nexus.ko $(DESTDIR)/
	cp build/area.ko $(DESTDIR)/
	cp build/nexus_node_monitor.ko $(DESTDIR)/

clean:
	rm -rf deps.h *.o *.ko *.mod.c *.symvers *.order .*.cmd .tmp_versions *.mod *.o .*.o .*.d
