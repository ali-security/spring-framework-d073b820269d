/*
 * Copyright 2002-2026 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.http.codec.multipart;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import org.springframework.core.ResolvableType;
import org.springframework.core.codec.DecodingException;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.codec.HttpMessageReader;
import org.springframework.util.MultiValueMap;
import org.springframework.web.testfixture.http.server.reactive.MockServerHttpRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link MultipartHttpMessageReader}, in particular that the parts
 * collected so far are deleted when the collected map is discarded.
 */
class MultipartHttpMessageReaderTests {

	private static final ResolvableType ELEMENT_TYPE =
			ResolvableType.forClassWithGenerics(MultiValueMap.class, String.class, Part.class);

	private static final String LOREM_IPSUM = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. Integer iaculis metus id vestibulum nullam.";

	private static final String BOUNDARY = "simple-boundary";


	@Test
	void partsKeptOnSuccess() {
		TestPart part1 = new TestPart("file");
		TestPart part2 = new TestPart("files");
		TestPart part3 = new TestPart("files");
		MultipartHttpMessageReader reader = createReader(Flux.<Part>just(part1, part2, part3));

		StepVerifier.create(reader.readMono(ELEMENT_TYPE, createRequest(), Collections.emptyMap()))
				.consumeNextWith(map -> {
					assertThat(map).hasSize(2);
					assertThat(map.get("file")).containsExactly(part1);
					assertThat(map.get("files")).containsExactly(part2, part3);
				})
				.verifyComplete();

		assertThat(part1.deleteCount()).isZero();
		assertThat(part2.deleteCount()).isZero();
		assertThat(part3.deleteCount()).isZero();
	}

	@Test  // CVE-2026-22740
	void partsDeletedOnError() {
		TestPart part1 = new TestPart("file");
		TestPart part2 = new TestPart("files");
		TestPart part3 = new TestPart("files");
		MultipartHttpMessageReader reader = createReader(Flux.<Part>just(part1, part2, part3)
				.concatWith(Flux.error(new DecodingException("Too many parts"))));

		StepVerifier.create(reader.readMono(ELEMENT_TYPE, createRequest(), Collections.emptyMap()))
				.expectError(DecodingException.class)
				.verify(Duration.ofSeconds(5));

		assertThat(part1.deleteCount()).isEqualTo(1);
		assertThat(part2.deleteCount()).isEqualTo(1);
		assertThat(part3.deleteCount()).isEqualTo(1);
	}

	@Test  // CVE-2026-22740
	void partsDeletedOnCancel() {
		TestPart part1 = new TestPart("file");
		TestPart part2 = new TestPart("files");
		TestPart part3 = new TestPart("files");
		MultipartHttpMessageReader reader = createReader(Flux.<Part>just(part1, part2, part3)
				.concatWith(Flux.never()));

		Disposable subscription = reader.readMono(ELEMENT_TYPE, createRequest(), Collections.emptyMap()).subscribe();

		// parts are collected, but the multipart content is not complete yet
		assertThat(part1.deleteCount()).isZero();
		assertThat(part2.deleteCount()).isZero();
		assertThat(part3.deleteCount()).isZero();

		subscription.dispose();

		assertThat(part1.deleteCount()).isEqualTo(1);
		assertThat(part2.deleteCount()).isEqualTo(1);
		assertThat(part3.deleteCount()).isEqualTo(1);
	}

	@Test
	void filePartKeptOnSuccess(@TempDir Path tempDir) throws Exception {
		Path storageDir = tempDir.resolve("storage");
		DefaultPartHttpMessageReader partReader = createDiskPartReader(storageDir);
		MultipartHttpMessageReader reader = new MultipartHttpMessageReader(partReader);

		MockServerHttpRequest request = createRequest(filePart("file1", "a.txt") + "--" + BOUNDARY + "--\r\n");

		MultiValueMap<String, Part> map = reader.readMono(ELEMENT_TYPE, request, Collections.emptyMap())
				.block(Duration.ofSeconds(5));

		assertThat(map).isNotNull();
		assertThat(map.getFirst("file1")).isInstanceOf(FilePart.class);
		assertThat(listFiles(storageDir)).hasSize(1);

		map.getFirst("file1").delete().block(Duration.ofSeconds(5));
		assertThat(listFiles(storageDir)).isEmpty();
	}

	@Test  // CVE-2026-22740
	void tempFilesDeletedWhenTooManyParts(@TempDir Path tempDir) throws Exception {
		Path storageDir = tempDir.resolve("storage");
		DefaultPartHttpMessageReader partReader = createDiskPartReader(storageDir);
		partReader.setMaxParts(1);
		MultipartHttpMessageReader reader = new MultipartHttpMessageReader(partReader);

		MockServerHttpRequest request = createRequest(
				filePart("file1", "a.txt") + filePart("file2", "b.txt") + "--" + BOUNDARY + "--\r\n");

		StepVerifier.create(reader.readMono(ELEMENT_TYPE, request, Collections.emptyMap()))
				.expectError(DecodingException.class)
				.verify(Duration.ofSeconds(5));

		awaitEmpty(storageDir);
	}


	@SuppressWarnings("unchecked")
	private static MultipartHttpMessageReader createReader(Flux<Part> parts) {
		HttpMessageReader<Part> partReader = mock(HttpMessageReader.class);
		given(partReader.read(any(), any(), any())).willReturn(parts);
		return new MultipartHttpMessageReader(partReader);
	}

	private static DefaultPartHttpMessageReader createDiskPartReader(Path storageDir) throws IOException {
		DefaultPartHttpMessageReader partReader = new DefaultPartHttpMessageReader();
		partReader.setMaxInMemorySize(10);
		partReader.setFileStorageDirectory(storageDir);
		return partReader;
	}

	private static MockServerHttpRequest createRequest() {
		return MockServerHttpRequest.post("/")
				.contentType(MediaType.MULTIPART_FORM_DATA)
				.build();
	}

	private static MockServerHttpRequest createRequest(String body) {
		return MockServerHttpRequest.post("/")
				.contentType(MediaType.parseMediaType("multipart/form-data;boundary=" + BOUNDARY))
				.body(body);
	}

	private static String filePart(String name, String filename) {
		return "--" + BOUNDARY + "\r\n" +
				"Content-Disposition: form-data; name=\"" + name + "\"; filename=\"" + filename + "\"\r\n" +
				"Content-Type: text/plain\r\n" +
				"\r\n" +
				LOREM_IPSUM + "\r\n";
	}

	private static List<Path> listFiles(Path dir) throws IOException {
		try (Stream<Path> files = Files.list(dir)) {
			return files.toList();
		}
	}

	private static void awaitEmpty(Path dir) throws Exception {
		long deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
		while (!listFiles(dir).isEmpty() && System.nanoTime() < deadline) {
			Thread.sleep(50);
		}
		assertThat(listFiles(dir)).as("Temporary multipart files left in " + dir).isEmpty();
	}


	private static class TestPart implements Part {

		private final String name;

		private final AtomicInteger deleteCount = new AtomicInteger();

		TestPart(String name) {
			this.name = name;
		}

		@Override
		public String name() {
			return this.name;
		}

		@Override
		public HttpHeaders headers() {
			return new HttpHeaders();
		}

		@Override
		public Flux<DataBuffer> content() {
			return Flux.empty();
		}

		@Override
		public Mono<Void> delete() {
			return Mono.fromRunnable(this.deleteCount::incrementAndGet);
		}

		int deleteCount() {
			return this.deleteCount.get();
		}
	}

}
