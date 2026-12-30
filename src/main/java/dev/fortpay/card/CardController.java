package dev.fortpay.card;

import java.util.List;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import dev.fortpay.common.ClientIp;
import dev.fortpay.common.CurrentUser;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** Part 8: /api/cards. The customer is always the one in the token; card ids are only ever looked up with them. */
@RestController
@RequestMapping("/api/cards")
public class CardController {

    /** paymentMethod: the token the gateway's own card form returned (Stripe: "pm_..."). */
    public record SaveCard(@NotBlank @Size(max = 120) String paymentMethod) {
    }

    private final CardService cards;

    public CardController(CardService cards) {
        this.cards = cards;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public SavedCard save(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody SaveCard body, HttpServletRequest request) {
        return cards.save(CurrentUser.id(jwt), body.paymentMethod(), ClientIp.of(request));
    }

    @GetMapping
    public List<SavedCard> list(@AuthenticationPrincipal Jwt jwt) {
        return cards.list(CurrentUser.id(jwt));
    }

    @DeleteMapping("/{cardId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void remove(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID cardId, HttpServletRequest request) {
        cards.remove(CurrentUser.id(jwt), cardId, ClientIp.of(request));
    }
}
