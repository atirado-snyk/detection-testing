// CASE:C2 wired reading: minimal caller passing three @RequestParam values straight into list(...).
package com.example.wired;

import com.example.wired.mapper.OrderMapper;
import com.example.wired.model.Order;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class C2OrderListController {

    private OrderMapper orderMapper;

    @GetMapping("/orders")
    public List<Order> list(@RequestParam Long ownerId, @RequestParam String sortField, @RequestParam String sortDir) {
        return orderMapper.list(ownerId, sortField, sortDir); // CASE:C2-wired CALLER
    }
}
