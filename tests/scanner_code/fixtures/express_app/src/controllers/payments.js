// Synthetic fixture: a controller exported without a route call.
const axios = require("axios");

exports.createPayment = async function (req, res) {
  await axios.post("https://psp.example.in/pay", req.body);
  const upi = req.body.payer.upi_id;
  req.body.items.forEach((item) => console.log(item));
  res.json({ upi });
};

exports.notAHandler = (order) => order.body.total;
