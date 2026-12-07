import axios from "axios";

export async function getStock(id: string) {
  const res = await axios.get(`/v1/items/${id}`);
  const { stock_count } = res.data;
  return stock_count;
}
