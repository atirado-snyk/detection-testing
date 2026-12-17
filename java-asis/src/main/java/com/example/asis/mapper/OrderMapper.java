// CASE:C2 MyBatis mapper interface (as-is reading: no caller).
package com.example.asis.mapper;

import com.example.asis.model.Order;
import java.util.List;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface OrderMapper {
    List<Order> list(@Param("ownerId") Long ownerId, @Param("sortField") String sortField, @Param("sortDir") String sortDir);
}
