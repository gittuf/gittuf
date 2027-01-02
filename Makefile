# SPDX-License-Identifier: Apache-2.0

ifeq ($(OS),Windows_NT)
  DEVNULL := nul
else
  DEVNULL := /dev/null
endif

# Fall back to "devel" when git describe fails, e.g. in a source tarball without .git.
GIT_VERSION ?= $(or $(shell git describe --tags --always --dirty 2>$(DEVNULL)),devel)

LDFLAGS=-buildid= -X github.com/gittuf/gittuf/internal/version.gitVersion=$(GIT_VERSION)

.PHONY : just-build build just-install install e2e fmt test generate

default : install

build : test just-build

just-build :
ifeq ($(OS),Windows_NT)
	set CGO_ENABLED=0
	go build -trimpath -ldflags "$(LDFLAGS)" -o dist/gittuf.exe .
	set CGO_ENABLED=
else
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/gittuf .
endif

install : test just-install

just-install :
ifeq ($(OS),Windows_NT)
	set CGO_ENABLED=0
	go install -trimpath -ldflags "$(LDFLAGS)" github.com/gittuf/gittuf
	set CGO_ENABLED=
else
	CGO_ENABLED=0 go install -trimpath -ldflags "$(LDFLAGS)" github.com/gittuf/gittuf
endif

e2e : just-build
ifeq ($(OS),Windows_NT)
	GITTUF_BIN="$(CURDIR)/dist/gittuf.exe" bash ./tests/run_e2e_tests.sh
else
	GITTUF_BIN="$(CURDIR)/dist/gittuf" bash ./tests/run_e2e_tests.sh
endif

test :
	go test -race -timeout 20m -v ./...

fmt :
	go fmt ./...

generate :
	go generate ./...
