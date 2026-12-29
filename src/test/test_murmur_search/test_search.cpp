#include <RateSearch.h>
#include <unity.h>

void setUp() {}
void tearDown() {}

static constexpr uint8_t RATES = 18;
// How long a receiver looks at each rate, in ms: about the 18 rates of an LR1121 with 40 channels
static const uint16_t usual[RATES] = {180, 710, 880, 880, 1760, 1760, 3520, 7040, 3520, 180, 180, 360, 710, 1060, 1410, 2350, 3520, 7040};

// The receiver's side of it, as in cycleRfMode()
struct Search
{
    RateSearch search;
    uint16_t looks[RATES];
    uint32_t now = 1000;
    uint8_t rate, turn;
    unsigned round[RATES] = {}; // visits in turn
    unsigned extra[RATES] = {}; // visits in between
    uint32_t inTurn = 0, inBetween = 0; // ms

    explicit Search(const uint8_t start) : rate(start), turn((start + 1) % RATES)
    {
        for (uint8_t i = 0; i < RATES; ++i)
            looks[i] = usual[i];
    }

    void step()
    {
        now += looks[rate];
        rate = search.next(rate, looks[rate], turn, now);
        if (rate == turn)
        {
            ++round[rate];
            inTurn += looks[rate];
            turn = (turn + 1) % RATES;
        }
        else
        {
            ++extra[rate];
            inBetween += looks[rate];
        }
    }

    // All rates come in turn, none is left out or comes twice, and a round takes at most a third longer
    void check() const
    {
        for (uint8_t i = 0; i < RATES; ++i)
            TEST_ASSERT_UINT_WITHIN(1, round[0], round[i]);
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(inTurn / 3 + 7040, inBetween);
    }
};

void test_the_last_rate_comes_in_between()
{
    for (uint8_t home = 0; home < RATES; ++home)
    {
        Search s(home);
        s.search.setHome(home);
        const uint32_t away = 3 * usual[home] > 2500 ? 3 * usual[home] : 2500;
        uint32_t left = s.now + usual[home];
        for (int i = 0; i < 1000; ++i)
        {
            const uint8_t before = s.rate;
            const unsigned extra = s.extra[home];
            s.step();
            if (before == home)
                left = s.now;
            // It goes back as soon as the time is over, and not before
            if (s.extra[home] != extra)
                TEST_ASSERT_GREATER_OR_EQUAL_UINT32(away, s.now - left);
            else if (s.rate != home)
            {
                TEST_ASSERT_LESS_THAN_UINT32(away, s.now - left);
                TEST_ASSERT_EQUAL_UINT(0, s.extra[s.rate]);
            }
        }
        TEST_ASSERT_GREATER_THAN_UINT(20, s.extra[home]);
        s.check();
    }
}

// Another pilot's packets hold the receiver for five seconds on each visit
void test_a_long_look_is_paid_for()
{
    Search s(2);
    s.search.setHome(2);
    s.looks[2] = 5000;
    for (int i = 0; i < 1000; ++i)
        s.step();
    TEST_ASSERT_GREATER_THAN_UINT(20, s.extra[2]);
    s.check();
}

void test_without_a_last_rate_all_come_in_turn()
{
    Search s(0);
    for (int i = 0; i < 1000; ++i)
        s.step();
    TEST_ASSERT_EQUAL_UINT32(0, s.inBetween);
    s.check();
}

void test_the_last_rate_can_change()
{
    Search s(2);
    s.search.setHome(2);
    for (int i = 0; i < 100; ++i)
        s.step();
    TEST_ASSERT_GREATER_THAN_UINT(0, s.extra[2]);
    const unsigned before = s.extra[2];
    s.search.setHome(13);
    for (int i = 0; i < 100; ++i)
        s.step();
    TEST_ASSERT_EQUAL_UINT(before, s.extra[2]);
    TEST_ASSERT_GREATER_THAN_UINT(0, s.extra[13]);
}

int main()
{
    UNITY_BEGIN();
    RUN_TEST(test_the_last_rate_comes_in_between);
    RUN_TEST(test_a_long_look_is_paid_for);
    RUN_TEST(test_without_a_last_rate_all_come_in_turn);
    RUN_TEST(test_the_last_rate_can_change);
    return UNITY_END();
}
