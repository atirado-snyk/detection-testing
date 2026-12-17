// CASE:C8 IDOR. Snyk Customer code between the markers is verbatim.
package com.example.asis;

import com.example.asis.model.Order;
import com.example.asis.model.User;
import com.example.asis.repo.OrderRepository;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class C8OrderController {

    private OrderRepository orderRepo;

    // --- Snyk Customer code start ---
    @GetMapping("/orders/{id}")
    public Order get(@PathVariable Long id, @AuthenticationPrincipal User me) {
        return orderRepo.findById(id).orElseThrow();   // no ownership check // CASE:C8 SINK
    }
    // --- Snyk Customer code end ---
}
