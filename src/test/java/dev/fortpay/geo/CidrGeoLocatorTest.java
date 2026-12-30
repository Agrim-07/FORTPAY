package dev.fortpay.geo;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import dev.fortpay.support.TestProperties;

/** Part 4: the demo IP ranges resolve, narrow ranges win, and junk or private addresses give no location. */
class CidrGeoLocatorTest {

    private final GeoLocator geo = new CidrGeoLocator(TestProperties.withAuthLimit(20));

    @Test
    void documentationAddressesMapToTheirDemoCities() {
        assertThat(geo.locate("203.0.113.10")).get().extracting(GeoPoint::cityName).isEqualTo("Mumbai");
        assertThat(geo.locate("203.0.113.70")).get().extracting(GeoPoint::cityName).isEqualTo("Haridwar");
        assertThat(geo.locate("198.51.100.20")).get().extracting(GeoPoint::countryIsoCode).isEqualTo("DE");
        assertThat(geo.locate("2001:db8::1")).get().extracting(GeoPoint::countryIsoCode).isEqualTo("NL");
    }

    @Test
    void unknownPrivateAndInvalidAddressesHaveNoLocation() {
        assertThat(geo.locate("10.0.0.5")).isEmpty();
        assertThat(geo.locate("127.0.0.1")).isEmpty();
        assertThat(geo.locate("not-an-ip")).isEmpty();
        assertThat(geo.locate(null)).isEmpty();
    }
}
