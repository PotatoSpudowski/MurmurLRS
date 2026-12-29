# MurmurLRS link simulator.
#   make            build the simulator and the four endpoints
#   make baseline   build MurmurLRS endpoints from BASE_REF (default master) for comparison
#   make bench      build both and run the benchmarks (see run_benchmarks.py)
#   make reconnects build both and compare random reconnects (see reconnect.py)
# The encryption key comes from MURMUR_BINDING_PHRASE, default the public CI fixture.

SRC     := ../src
BUILD   := build
GEN     := $(BUILD)/gen
# A change to any firmware header rebuilds everything.
HDRS    := $(wildcard $(SRC)/include/*.h $(SRC)/lib/*/*.h $(SRC)/lib/*/*/*.h $(SRC)/lib/*/*/*/*.h)

LIBDIRS := $(patsubst %/.,%,$(wildcard $(SRC)/lib/*/.))
INC     := -I$(SRC)/include $(addprefix -I,$(LIBDIRS)) -I$(GEN) -I.
COMMON  := -O2 -g -fPIC -fvisibility=hidden -DTARGET_NATIVE -DUNIT_TEST=1 -DPROGMEM= $(INC)
CXXFLAGS_EP := -std=c++11 $(COMMON)
CFLAGS_EP   := -std=c99 $(COMMON)

STOCK_SRC  := endpoint.cpp $(SRC)/lib/OTA/OTA.cpp $(SRC)/lib/CRC/crc.cpp
MURMUR_CXX := $(SRC)/lib/MurmurLink/MurmurLink.cpp $(wildcard $(SRC)/lib/MurmurSession/*.cpp) \
              $(wildcard $(SRC)/lib/MurmurSession/vendor/*.cpp)
MURMUR_C   := $(SRC)/lib/MurmurEncrypt/murmur.c $(SRC)/lib/MurmurEncrypt/ascon.c
# endpoint.cpp models tx_main.cpp and rx_main.cpp, so it follows the rules of the tree being built.
RX_MODEL   := $(shell grep -q murmurLinkProven $(SRC)/src/rx_main.cpp 2>/dev/null && echo -DSIM_RX_SYNC_GUARD)
# The transmitter's: whether SYNCs go on after a rate change until telemetry is back, whether the
# announcement fits the new rate's hop cycle, how late telemetry is before SYNCs come often again, whether
# they go out in slot 3 of a hop instead of slot 2, for how many disconnect timeouts after a start the receiver
# may miss a rate change, how long (ms, slots) the transmitter then looks for it on each rate, and whether its
# count starts away from the receiver's when a change is undone.
TX_MODEL   := $(shell grep -q tlmSinceRateChange $(SRC)/src/tx_main.cpp 2>/dev/null && echo -DSIM_TX_SYNC_BURST)
TX_MODEL   += $(shell grep -q SyncSpamAmountBeforeChange $(SRC)/src/tx_main.cpp 2>/dev/null && echo -DSIM_TX_LONG_ANNOUNCE)
TX_MODEL   += $(shell sed -n 's/.*now - LastTLMpacketRecv_Ms > .*interval \* \([0-9]*\) \/ \([0-9]*\)U.*/-DSIM_TX_SYNC_OVERDUE=\1\/\2/p' $(SRC)/src/tx_main.cpp 2>/dev/null)
TX_MODEL   += $(shell grep -q 'secondSpamSlot = 3' $(SRC)/src/tx_main.cpp 2>/dev/null && echo -DSIM_TX_SPAM_SLOT3)
TX_MODEL   += $(shell sed -n 's/.*millis() - UartConnected_Ms < \([0-9]*\)U \* .*DisconnectTimeoutMs.*/-DSIM_TX_WAITS_FOR_RX=\1/p' $(SRC)/src/tx_main.cpp 2>/dev/null)
TX_MODEL   += $(shell sed -n 's/.*lookTime = std::max<uint32_t>.\([0-9]*\), \([0-9]*\) \* .*interval.*/-DSIM_TX_LOOK_MS=\1 -DSIM_TX_LOOK_SLOTS=\2/p' $(SRC)/src/tx_main.cpp 2>/dev/null)
TX_MODEL   += $(shell grep -q 'ModParams == leftRate' $(SRC)/src/tx_main.cpp 2>/dev/null && echo -DSIM_TX_COUNT_AWAY)

ENDPOINTS := $(BUILD)/ep_tx_stock.so $(BUILD)/ep_rx_stock.so $(BUILD)/ep_tx_murmur.so $(BUILD)/ep_rx_murmur.so

# The receiver's: whether a save costs it the link, whether it stays on a rate while tentative, whether it
# needs data from after the SYNC to be connected, its shortest stay on a rate, how long it remembers the
# old one, its shortest stay where it hears packets, and whether the handshake or its fragments keep it on a connection.
RX_MODEL  += $(shell grep -q murmurSaveTentative $(SRC)/src/rx_main.cpp 2>/dev/null && echo -DSIM_RX_KEEPS_LINK)
RX_MODEL  += $(shell sed -n '/^static void cycleRfMode/,/^}/p' $(SRC)/src/rx_main.cpp 2>/dev/null | grep -q 'connectionState == tentative' && echo -DSIM_RX_TENTATIVE_STAYS)
RX_MODEL  += $(shell grep -q 'LastValidPacket - murmurTentativeMillis' $(SRC)/src/rx_main.cpp 2>/dev/null && echo -DSIM_RX_NEEDS_NEW_DATA)
RX_MODEL  += $(shell sed -n 's/.*murmurMinRateWait = \([0-9]*\);.*/-DSIM_RX_MIN_RATE_WAIT=\1/p' $(SRC)/src/rx_main.cpp 2>/dev/null)
RX_MODEL  += $(shell sed -n 's/.*murmurOldRateMemory = \([0-9]*\);.*/-DSIM_RX_OLD_RATE_MEMORY=\1/p' $(SRC)/src/rx_main.cpp 2>/dev/null)
RX_MODEL  += $(shell sed -n 's/.*murmurHeardWait = \([0-9]*\);.*/-DSIM_RX_HEARD_WAIT=\1/p' $(SRC)/src/rx_main.cpp 2>/dev/null)
RX_MODEL  += $(shell grep -q 'handshakeHeard = MurmurPoll' $(SRC)/src/rx_main.cpp 2>/dev/null && echo -DSIM_RX_HANDSHAKE_COUNTS)
RX_MODEL  += $(shell grep -q 'handshakeHeard == MurmurLink::Message' $(SRC)/src/rx_main.cpp 2>/dev/null && echo -DSIM_RX_FRAGMENTS_COUNT)

# Whether receivers with the same phrase have IDs and leave each other telemetry slots
RX_MODEL  += $(shell grep -q MurmurReceiverId $(SRC)/src/rx_main.cpp 2>/dev/null && echo -DSIM_RX_ID)

all: $(BUILD)/linksim $(ENDPOINTS) $(BUILD)/reconnect

# Recheck the environment on each invocation. write_key_header preserves the
# timestamp when the generated contents are unchanged.
.PHONY: FORCE
FORCE:
$(GEN)/murmur_key_generated.h: FORCE $(SRC)/python/murmur_key.py
	@mkdir -p $(GEN)
	python3 -I -c "import os,sys; sys.path.insert(0,'$(SRC)/python'); \
from murmur_key import write_key_header; \
write_key_header('$(GEN)', os.environ.get('MURMUR_BINDING_PHRASE') or 'ci-only-not-a-secret')"

$(GEN)/sim_tables.h: gen_tables.py $(SRC)/src/common.cpp $(SRC)/include/common.h
	@mkdir -p $(GEN)
	python3 -I gen_tables.py $(SRC)/src/common.cpp $@

# Each endpoint links its own copy of the firmware objects and globals.
$(BUILD)/ep_tx_stock.so: $(STOCK_SRC) endpoint_api.h $(HDRS)
	@mkdir -p $(BUILD)
	$(CXX) $(CXXFLAGS_EP) -DTARGET_TX -DSIM_TX -shared -Wl,-Bsymbolic $(STOCK_SRC) -o $@

$(BUILD)/ep_rx_stock.so: $(STOCK_SRC) endpoint_api.h $(HDRS)
	@mkdir -p $(BUILD)
	$(CXX) $(CXXFLAGS_EP) -DTARGET_RX -DSIM_RX -shared -Wl,-Bsymbolic $(STOCK_SRC) -o $@

$(BUILD)/murmur_c.o: $(MURMUR_C) $(HDRS)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS_EP) -c $(SRC)/lib/MurmurEncrypt/murmur.c -o $(BUILD)/murmur.o
	$(CC) $(CFLAGS_EP) -c $(SRC)/lib/MurmurEncrypt/ascon.c -o $(BUILD)/ascon.o
	ld -r $(BUILD)/murmur.o $(BUILD)/ascon.o -o $@

$(BUILD)/ep_tx_murmur.so: $(STOCK_SRC) $(MURMUR_CXX) $(BUILD)/murmur_c.o $(GEN)/murmur_key_generated.h endpoint_api.h $(SRC)/src/tx_main.cpp $(HDRS)
	$(CXX) $(CXXFLAGS_EP) -DMURMUR_ENCRYPT $(TX_MODEL) -DTARGET_TX -DSIM_TX -shared -Wl,-Bsymbolic \
		$(STOCK_SRC) $(MURMUR_CXX) $(BUILD)/murmur_c.o -o $@

$(BUILD)/ep_rx_murmur.so: $(STOCK_SRC) $(MURMUR_CXX) $(BUILD)/murmur_c.o $(GEN)/murmur_key_generated.h endpoint_api.h $(SRC)/src/rx_main.cpp $(HDRS)
	$(CXX) $(CXXFLAGS_EP) -DMURMUR_ENCRYPT $(RX_MODEL) -DTARGET_RX -DSIM_RX -shared -Wl,-Bsymbolic \
		$(STOCK_SRC) $(MURMUR_CXX) $(BUILD)/murmur_c.o -o $@

$(BUILD)/linksim: linksim.cpp endpoint_api.h $(GEN)/sim_tables.h
	@mkdir -p $(BUILD)
	$(CXX) -std=c++17 -O2 -g -Wall -I$(GEN) -I. linksim.cpp -ldl -o $@

# The handshake alone, TX and RX MurmurLink on a slot loop, for many random reconnects.
$(BUILD)/reconnect: reconnect.cpp $(MURMUR_CXX) $(HDRS)
	@mkdir -p $(BUILD)
	$(CXX) -std=c++17 -O2 -g -Wall -DTARGET_NATIVE -DUNIT_TEST=1 -DPROGMEM= -DMURMUR_ENCRYPT \
		-I$(SRC)/include -I$(SRC)/lib/MurmurLink -I$(SRC)/lib/MurmurSession reconnect.cpp $(MURMUR_CXX) -o $@

# Endpoints built from another revision (default master) for before/after runs.
BASE_REF ?= master
BASE_TARGETS := $(BUILD)/baseline/ep_tx_murmur.so $(BUILD)/baseline/ep_rx_murmur.so $(BUILD)/baseline/reconnect
baseline:
	rm -rf $(BUILD)/baseline-src $(BUILD)/baseline && mkdir -p $(BUILD)/baseline-src
	git -C .. archive "$(BASE_REF)" src | tar -x -C $(BUILD)/baseline-src
	$(MAKE) SRC=$(BUILD)/baseline-src/src BUILD=$(BUILD)/baseline $(BASE_TARGETS)

bench: all baseline
	python3 -I run_benchmarks.py

# The handshake comparison does not load shared libraries.
reconnects: $(BUILD)/reconnect
	$(MAKE) baseline BASE_TARGETS=$(BUILD)/baseline/reconnect
	python3 -I reconnect.py

clean:
	rm -rf $(BUILD)

.PHONY: all baseline bench reconnects clean
