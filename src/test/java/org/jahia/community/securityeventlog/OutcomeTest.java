package org.jahia.community.securityeventlog;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class OutcomeTest {

    @Test
    public void parsesAnOutcomeInAnyCase() {
        assertEquals(Outcome.DENIED, Outcome.parse(" Denied "));
        assertEquals(Outcome.SUCCESS, Outcome.parse("success"));
    }

    @Test
    public void returnsNullForATextThatNamesNoOutcome() {
        assertNull(Outcome.parse("maybe"));
        assertNull(Outcome.parse(null));
    }

    @Test
    public void parsesTheOutcomeOfAProducerThatDoesNotKnowTheResult() {
        assertEquals(Outcome.UNKNOWN, Outcome.parse("unknown"));
        assertEquals("unknown", Outcome.UNKNOWN.text());
    }

    @Test
    public void writesTheOutcomeInLowerCase() {
        assertEquals("failure", Outcome.FAILURE.text());
    }

    @Test
    public void readsNoOutcomeInATextWithACharacterOutsideAscii() {
        // The long s and the Kelvin sign equal "s" and "k" in a comparison that ignores the case.
        assertNull(Outcome.parse("\u017fuccess"));
        assertNull(Outcome.parse("un\u212anown"));
    }
}
