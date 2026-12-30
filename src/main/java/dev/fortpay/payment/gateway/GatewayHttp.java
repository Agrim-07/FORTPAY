package dev.fortpay.payment.gateway;

import java.net.http.HttpClient;
import java.util.function.Consumer;

import org.springframework.http.HttpHeaders;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import dev.fortpay.config.FortPayProperties;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.MissingNode;

/**
 * The shared plumbing for calling a gateway's HTTPS API: timeouts, and turning every kind of failure into one
 * GatewayException. RazorpayGateway and StripeGateway use it, so neither repeats this code.
 * Why timeouts matter: without them, a gateway that hangs would hold one of our request threads (and the
 * user's request) for minutes. connect-timeout limits opening the connection, read-timeout limits waiting
 * for the answer.
 */
@Component
public class GatewayHttp {

    private final JdkClientHttpRequestFactory requestFactory;
    private final ObjectMapper json;

    public GatewayHttp(FortPayProperties properties, ObjectMapper json) {
        FortPayProperties.Gateway settings = properties.gateway();
        HttpClient httpClient = HttpClient.newBuilder().connectTimeout(settings.connectTimeout()).build();
        this.requestFactory = new JdkClientHttpRequestFactory(httpClient);
        this.requestFactory.setReadTimeout(settings.readTimeout());
        this.json = json;
    }

    /** A client for one gateway: its base URL plus the headers every call needs (usually authentication). */
    public RestClient client(String baseUrl, Consumer<HttpHeaders> defaultHeaders) {
        return RestClient.builder()
                .requestFactory(requestFactory)
                .baseUrl(baseUrl)
                .defaultHeaders(defaultHeaders)
                .build();
    }

    /** Turns our request object into JSON text (Razorpay's API takes JSON bodies). */
    public String toJson(Object body) {
        return json.writeValueAsString(body);
    }

    /**
     * Sends the request and returns the "id" field of the JSON answer.
     * Any failure (network error, timeout, 4xx/5xx status, unreadable or id-less answer) becomes a
     * GatewayException that names the gateway but carries none of its response text to the client.
     */
    public String sendForId(Provider provider, RestClient.RequestHeadersSpec<?> request) {
        String id = sendForJson(provider, request).path("id").asString("");
        if (id.isBlank()) {
            throw new GatewayException(provider + " answered without an order id", null);
        }
        return id;
    }

    /** Part 8: the same, returning the whole JSON answer (a saved card's details). Same failure rules. */
    public JsonNode sendForJson(Provider provider, RestClient.RequestHeadersSpec<?> request) {
        try {
            String body = request.retrieve().body(String.class);
            return body == null ? MissingNode.getInstance() : json.readTree(body);
        } catch (RestClientException | JacksonException e) {
            throw new GatewayException(provider + " request failed: " + e.getClass().getSimpleName(), e);
        }
    }
}
