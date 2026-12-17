// CASE:C2 MyBatis mapper interface (wired reading).
package com.example.wired.mapper;

import com.example.wired.model.Order;
import java.util.List;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface OrderMapper {
    List<Order> list(@Param("ownerId") Long ownerId, @Param("sortField") String sortField, @Param("sortDir") String sortDir);
}
