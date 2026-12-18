pub fn price(quantity: u32) -> u32 {
    let unit_price = if quantity >= 5 { 3000 } else { 4000 };
    quantity * unit_price
}
