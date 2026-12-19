@0xd4a1c2b3e5f60718;

struct Country {
  name @0 :Text;
  population @1 :Int64;
  dataAge @2 :Text;
  languages @3 :List(Text);
}

struct CountryList {
  countries @0 :List(Country);
}
