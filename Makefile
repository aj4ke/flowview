ROUTER   = root@10.0.0.116
DIR      = /root/flowview
IFACE   ?= eth0

.PHONY: build deploy clean

build: bpf_bpfel.go
	GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o flowview .

bpf_bpfel.go: flow.c gen.go
	docker build -t flowview .
	docker run --rm -v $(PWD):/bpf flowview sh -c 'go mod tidy && go generate ./...'

deploy: build
	ssh $(ROUTER) '/etc/init.d/flowview stop 2>/dev/null; mkdir -p $(DIR)'
	scp -O flowview $(ROUTER):$(DIR)/
	scp -O flowview.init $(ROUTER):/etc/init.d/flowview
	ssh $(ROUTER) '/etc/init.d/flowview start -iface $(IFACE) $(ARGS); sleep 1; logread -e flowview | tail -3'

clean:
	rm -f flowview bpf_bpfel.go bpf_bpfel.o
	-ssh $(ROUTER) '/etc/init.d/flowview stop; rm -rf $(DIR) /etc/init.d/flowview; ip link del xdptap0 2>/dev/null'
