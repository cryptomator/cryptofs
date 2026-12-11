package org.cryptomator.cryptofs.health.api;

import org.hamcrest.CoreMatchers;
import org.hamcrest.MatcherAssert;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;

public class CheckFailedTest {

	private static final Path PATH = Path.of("d", "AA", "aaaa", "dir.c9r");

	@Test
	@DisplayName("message-only constructor keeps legacy behaviour")
	public void testMessageOnlyConstructor() {
		var result = new CheckFailed("msg");

		MatcherAssert.assertThat(result.getSeverity(), CoreMatchers.is(DiagnosticResult.Severity.CRITICAL));
		MatcherAssert.assertThat(result.toString(), CoreMatchers.is("Check failed: msg"));
		MatcherAssert.assertThat(result.getCause().isEmpty(), CoreMatchers.is(true));
		MatcherAssert.assertThat(result.getEncryptedPath().isEmpty(), CoreMatchers.is(true));
		MatcherAssert.assertThat(result.details(), Matchers.anEmptyMap());
	}

	@Test
	@DisplayName("cause and encrypted path are returned and exposed in details")
	public void testConstructorWithCauseAndPath() {
		var cause = new IOException("simulated");

		var result = new CheckFailed("msg", cause, PATH);

		MatcherAssert.assertThat(result.getSeverity(), CoreMatchers.is(DiagnosticResult.Severity.CRITICAL));
		MatcherAssert.assertThat(result.toString(), CoreMatchers.is("Check failed: msg"));
		MatcherAssert.assertThat(result.getCause().orElseThrow(), Matchers.sameInstance(cause));
		MatcherAssert.assertThat(result.getEncryptedPath().orElseThrow(), Matchers.sameInstance(PATH));
		MatcherAssert.assertThat(result.details(), CoreMatchers.is(Map.of(CommonDetailKeys.ENCRYPTED_PATH, PATH.toString())));
	}

	@Test
	@DisplayName("null cause and null path are accepted")
	public void testConstructorWithNulls() {
		var result = new CheckFailed("msg", null, null);

		MatcherAssert.assertThat(result.getCause().isEmpty(), CoreMatchers.is(true));
		MatcherAssert.assertThat(result.getEncryptedPath().isEmpty(), CoreMatchers.is(true));
		MatcherAssert.assertThat(result.details(), Matchers.anEmptyMap());
	}

}
