obj-m += rootkit_scan.o

all:
	make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
	make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean

install:
	sudo insmod rootkit_scan.ko

uninstall:
	sudo rmmod rootkit_scan

.PHONY: all clean install uninstall
