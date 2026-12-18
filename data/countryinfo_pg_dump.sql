--
-- PostgreSQL database dump
--

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET client_min_messages = warning;

CREATE TABLE public.countryinfo (
    country text NOT NULL,
    population bigint NOT NULL,
    data_age date,
    languages text[]
);

ALTER TABLE public.countryinfo OWNER TO test_files;

COPY public.countryinfo (country, population, data_age, languages) FROM stdin;
china	135404000	2012-12-31	{chinese,mongolian,tibetan,uyghur,zhuang}
india	1210569573	2011-03-01	{hindi,english}
usa	316116000	2013-06-25	{english}
indonesia	237641326	2010-05-01	{indonesian}
brazil	193946886	2012-07-01	{portuguese}
\.

ALTER TABLE ONLY public.countryinfo
    ADD CONSTRAINT countryinfo_pkey PRIMARY KEY (country);

--
-- PostgreSQL database dump complete
--
