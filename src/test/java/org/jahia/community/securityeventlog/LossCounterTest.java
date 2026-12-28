package org.jahia.community.securityeventlog;

import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.Logger;

import static org.junit.Assert.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

public class LossCounterTest {

    private final SecurityEventLog log = mock(SecurityEventLog.class);
    private final Logger logger = mock(Logger.class);
    private long now;
    private LossCounter losses;

    @Before
    public void setUp() {
        losses = new LossCounter(log, logger, () -> now);
    }

    @Test
    public void countsEachLossAndWarnsOnceInAMinute() {
        for (int i = 0; i < 5; i++) {
            losses.lose("a request", new IllegalStateException("test"));
        }
        now = LossCounter.WARNING_INTERVAL_MILLIS;
        losses.lose("a request", new IllegalStateException("test"));

        verify(log, times(6)).recordLoss();
        verify(logger, times(2)).warn(anyString(), any(), any());
    }

    @Test
    public void keepsItsWarningOnOneShortLine() {
        losses.lose("the request /x\r\ny\u0085z\u2028" + "a".repeat(600), null);

        ArgumentCaptor<Object> what = ArgumentCaptor.forClass(Object.class);
        verify(logger).warn(anyString(), what.capture(), any());
        String text = what.getValue().toString();
        assertEquals("the request /x__y_z_aaa", text.substring(0, 23));
        assertEquals(LossCounter.MAX_TEXT_LENGTH, text.length());
    }

    @Test
    public void neverFailsWhenTheCountFails() {
        doThrow(new NoClassDefFoundError("test")).when(log).recordLoss();

        losses.lose("a request", new IllegalStateException("test"));

        verify(log).recordLoss();
    }
}
