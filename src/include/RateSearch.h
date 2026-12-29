#pragma once

#include <cstdint>

/**
 * @brief Which rate comes next while a receiver looks for the TX. In the air the TX is nearly always still on the rate
 * that worked last, but one round through all rates can take half a minute. So look at that rate again in between.
 *
 * At a slow rate one look takes seconds, and longer where other pilots' packets come in. So the next one in between comes
 * after three times as long: then a round takes at most a third longer. That matters when the TX is on another rate. WiFi
 * may start after a minute without a connection, and that ends the search for good.
 */
class RateSearch
{
public:
    // The TX was on this rate
    void setHome(const uint8_t rate) { home = rate; }

    /**
     * @brief Called when the search leaves a rate
     * @param rate the rate that it leaves
     * @param looked how long it has looked there, in ms
     * @param inTurn the next rate of the round
     * @return the rate to go to. If it isn't inTurn, that one is still to come
     */
    uint8_t next(const uint8_t rate, const uint32_t looked, const uint8_t inTurn, const uint32_t now)
    {
        if (rate == home)
        {
            leftHome = now;
            away = 3 * looked > MIN_AWAY ? 3 * looked : MIN_AWAY;
        }
        else if (home != NONE && now - leftHome >= away)
            return home;
        return inTurn;
    }

private:
    static constexpr uint8_t NONE = UINT8_MAX;
    static constexpr uint32_t MIN_AWAY = 2500; // ms

    uint8_t home = NONE;
    uint32_t leftHome = 0;
    uint32_t away = 0;
};
