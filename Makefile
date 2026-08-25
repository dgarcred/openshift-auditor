# OpenShift Auditor v0.2 — flujo de contenedor con Podman
IMAGE ?= openshift-auditor:0.2
ARGS  ?=

.PHONY: build run clean help

help:
	@echo "Targets disponibles:"
	@echo "  make build              Construye la imagen ($(IMAGE)) con Podman."
	@echo "  make run                Lanza una auditoría efímera (informe en reports/)."
	@echo "  make run ARGS=\"--model claude-opus-4-8\"   Pasa argumentos al auditor."
	@echo "  make clean              Elimina la imagen local."

build:
	podman build -t $(IMAGE) -f Dockerfile .

run:
	IMAGE=$(IMAGE) ./run-auditor.sh $(ARGS)

clean:
	-podman rmi $(IMAGE)
