package com.v2ray.ang.handler.mgmt

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class MgmtWelcomeTest {

    @Test
    fun `a new managed install gets the first-run screen`() {
        assertEquals(MgmtWelcome.SHOW, MgmtWelcome.decide(stored = "", enabled = true, usedBefore = false))
    }

    @Test
    fun `an install that was in use never sees it`() {
        assertEquals(MgmtWelcome.DONE, MgmtWelcome.decide(stored = "", enabled = true, usedBefore = true))
    }

    @Test
    fun `the decision is made once`() {
        assertEquals(MgmtWelcome.SHOW, MgmtWelcome.decide(stored = MgmtWelcome.SHOW, enabled = true, usedBefore = true))
        assertEquals(MgmtWelcome.DONE, MgmtWelcome.decide(stored = MgmtWelcome.DONE, enabled = true, usedBefore = false))
        assertEquals(MgmtWelcome.DONE, MgmtWelcome.decide(stored = MgmtWelcome.DONE, enabled = false, usedBefore = false))
    }

    @Test
    fun `nothing is decided while management is off`() {
        assertEquals("", MgmtWelcome.decide(stored = "", enabled = false, usedBefore = false))
        assertEquals("", MgmtWelcome.decide(stored = "", enabled = false, usedBefore = true))
    }
}
