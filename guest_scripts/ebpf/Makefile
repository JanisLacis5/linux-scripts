all: kern user

kern: xdp_kern.c
	clang -target bpf -g -O2 -Wall -c ./xdp_kern.c -o ./build/xdp_kern.o

user: xdp_user.c
	gcc -Wall xdp_user.c -o ./build/xdp_user -lbpf -lxdp
