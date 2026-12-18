CXX ?= g++
CC ?= gcc
CPPFLAGS += -I. -Itransport/reliability/include -Itransport/net/include -Ichat -Imembership -Istorage
CXXFLAGS ?= -std=c++17 -Wall -Wextra -Wpedantic -Werror -O2 -pthread
CFLAGS ?= -std=c11 -Wall -Wextra -Wpedantic -Werror -O2 -pthread -D_DEFAULT_SOURCE
LDLIBS += -pthread
SRC := app.cpp $(wildcard chat/*.cpp membership/*.cpp storage/*.cpp transport/reliability/src/*.cpp)
OBJ := $(patsubst %.cpp,build/%.o,$(SRC)) build/transport/net/src/udp_wrapper.o
.PHONY: all test clean
all: p2p_node
p2p_node: $(OBJ)
	$(CXX) $(CXXFLAGS) $(OBJ) $(LDLIBS) -o $@
build/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@
build/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@
build/regression: tests/regression.cpp $(filter-out build/app.o,$(OBJ))
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $^ $(LDLIBS) -o $@
test: p2p_node build/regression
	./build/regression
	python3 tests/lan_test.py
clean:
	rm -rf build p2p_node
-include $(OBJ:.o=.d)
